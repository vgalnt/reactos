/*
 * INF file parsing
 *
 * Copyright 2002 Alexandre Julliard for CodeWeavers
 *           2005-2006 Hervé Poussineau (hpoussin@reactos.org)
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301, USA
 */

/* Partially synced with Wine Staging 2.2 */

/* INCLUDES ******************************************************************/

#include "setupapi_private.h"
#include <ndk/obfuncs.h>

/* GLOBALS *******************************************************************/

#if !NT_API

/* Unicode constants */
static const WCHAR BackSlash[] = {'\\',0};
static const WCHAR Class[]  = {'C','l','a','s','s',0};
static const WCHAR ClassGUID[]  = {'C','l','a','s','s','G','U','I','D',0};
static const WCHAR InfDirectory[] = {'i','n','f','\\',0};
static const WCHAR InfFileSpecification[] = {'*','.','i','n','f',0};

#else

extern OSVERSIONINFOEXW OsVersionInfo; // OSVERSIONINFOEX OSVersionInfo
extern LPCWSTR DriversDirectory;
extern LPCWSTR SystemDirectory;
extern LPCWSTR InfSearchPaths;
extern LPCWSTR InfDirectory;
extern LPCWSTR OsDirectory; // WindowsDirectory
extern DWORD GlobalSetupFlags;

#endif

/* TYPES *********************************************************************/

#if !NT_API

#define CONTROL_Z  '\x1a'
#define MAX_SECTION_NAME_LEN  255
#define MAX_FIELD_LEN         511  /* larger fields get silently truncated */
/* actual string limit is MAX_INF_STRING_LENGTH+1 (plus terminating null) under Windows */
#define MAX_STRING_LEN        (MAX_INF_STRING_LENGTH+1)

/* inf file structure definitions */

struct field
{
    const WCHAR *text;         /* field text */
};

struct line
{
    int first_field;           /* index of first field in field array */
    int nb_fields;             /* number of fields in line */
    int key_field;             /* index of field for key or -1 if no key */
};

struct section
{
    const WCHAR *name;         /* section name */
    unsigned int nb_lines;     /* number of used lines */
    unsigned int alloc_lines;  /* total number of allocated lines in array below */
    struct line  lines[16];    /* lines information (grown dynamically, 16 is initial size) */
};

struct inf_file
{
    struct inf_file *next;            /* next appended file */
    WCHAR           *strings;         /* buffer for string data (section names and field values) */
    WCHAR           *string_pos;      /* position of next available string in buffer */
    unsigned int     nb_sections;     /* number of used sections */
    unsigned int     alloc_sections;  /* total number of allocated section pointers */
    struct section **sections;        /* section pointers array */
    unsigned int     nb_fields;
    unsigned int     alloc_fields;
    struct field    *fields;
    int              strings_section; /* index of [Strings] section or -1 if none */
    WCHAR           *filename;        /* filename of the INF */
};

/* parser definitions */

enum parser_state
{
    LINE_START,      /* at beginning of a line */
    SECTION_NAME,    /* parsing a section name */
    KEY_NAME,        /* parsing a key name */
    VALUE_NAME,      /* parsing a value name */
    EOL_BACKSLASH,   /* backslash at end of line */
    QUOTES,          /* inside quotes */
    LEADING_SPACES,  /* leading spaces */
    TRAILING_SPACES, /* trailing spaces */
    COMMENT,         /* inside a comment */
    NB_PARSER_STATES
};

struct parser
{
    const WCHAR      *start;        /* start position of item being parsed */
    const WCHAR      *end;          /* end of buffer */
    struct inf_file  *file;         /* file being built */
    enum parser_state state;        /* current parser state */
    enum parser_state stack[4];     /* state stack */
    int               stack_pos;    /* current pos in stack */

    int               cur_section;  /* index of section being parsed*/
    struct line      *line;         /* current line */
    unsigned int      line_pos;     /* current line position in file */
    unsigned int      broken_line;  /* first line containing invalid data (if any) */
    unsigned int      error;        /* error code */
    unsigned int      token_len;    /* current token len */
    WCHAR token[MAX_FIELD_LEN+1];   /* current token */
};

typedef const WCHAR * (*parser_state_func)( struct parser *parser, const WCHAR *pos );

/* parser state machine functions */
static const WCHAR *line_start_state( struct parser *parser, const WCHAR *pos );
static const WCHAR *section_name_state( struct parser *parser, const WCHAR *pos );
static const WCHAR *key_name_state( struct parser *parser, const WCHAR *pos );
static const WCHAR *value_name_state( struct parser *parser, const WCHAR *pos );
static const WCHAR *eol_backslash_state( struct parser *parser, const WCHAR *pos );
static const WCHAR *quotes_state( struct parser *parser, const WCHAR *pos );
static const WCHAR *leading_spaces_state( struct parser *parser, const WCHAR *pos );
static const WCHAR *trailing_spaces_state( struct parser *parser, const WCHAR *pos );
static const WCHAR *comment_state( struct parser *parser, const WCHAR *pos );

static const parser_state_func parser_funcs[NB_PARSER_STATES] =
{
    line_start_state,      /* LINE_START */
    section_name_state,    /* SECTION_NAME */
    key_name_state,        /* KEY_NAME */
    value_name_state,      /* VALUE_NAME */
    eol_backslash_state,   /* EOL_BACKSLASH */
    quotes_state,          /* QUOTES */
    leading_spaces_state,  /* LEADING_SPACES */
    trailing_spaces_state, /* TRAILING_SPACES */
    comment_state          /* COMMENT */
};

/* Unicode string constants */
static const WCHAR Version[]    = {'V','e','r','s','i','o','n',0};
static const WCHAR Signature[]  = {'S','i','g','n','a','t','u','r','e',0};
static const WCHAR Chicago[]    = {'$','C','h','i','c','a','g','o','$',0};
static const WCHAR WindowsNT[]  = {'$','W','i','n','d','o','w','s',' ','N','T','$',0};
static const WCHAR Windows95[]  = {'$','W','i','n','d','o','w','s',' ','9','5','$',0};
static const WCHAR LayoutFile[] = {'L','a','y','o','u','t','F','i','l','e',0};

#else
#endif

/* FUNCTIONS *****************************************************************/

#if !NT_API

/* extend an array, allocating more memory if necessary */
static void *grow_array( void *array, unsigned int *count, size_t elem )
{
    void *new_array;
    unsigned int new_count = *count + *count / 2;
    if (new_count < 32) new_count = 32;

    if (array)
	new_array = HeapReAlloc( GetProcessHeap(), HEAP_ZERO_MEMORY, array, new_count * elem );
    else
	new_array = HeapAlloc( GetProcessHeap(), HEAP_ZERO_MEMORY, new_count * elem );

    if (new_array)
        *count = new_count;
    else
        HeapFree( GetProcessHeap(), 0, array );
    return new_array;
}

/* get the directory of the inf file (as counted string, not null-terminated) */
static const WCHAR *get_inf_dir( const struct inf_file *file, unsigned int *len )
{
    const WCHAR *p = strrchrW( file->filename, '\\' );
    *len = p ? (p + 1 - file->filename) : 0;
    return file->filename;
}

/* find a section by name */
static int find_section( const struct inf_file *file, const WCHAR *name )
{
    unsigned int i;

    for (i = 0; i < file->nb_sections; i++)
        if (!strcmpiW( name, file->sections[i]->name )) return i;
    return -1;
}

/* find a line by name */
static struct line *find_line( struct inf_file *file, int section_index, const WCHAR *name )
{
    struct section *section;
    struct line *line;
    unsigned int i;

    if (section_index < 0 || section_index >= file->nb_sections) return NULL;
    section = file->sections[section_index];
    for (i = 0, line = section->lines; i < section->nb_lines; i++, line++)
    {
        if (line->key_field == -1) continue;
        if (!strcmpiW( name, file->fields[line->key_field].text )) return line;
    }
    return NULL;
}

/* add a section to the file and return the section index */
static int add_section( struct inf_file *file, const WCHAR *name )
{
    struct section *section;

    if (file->nb_sections >= file->alloc_sections)
    {
        if (!(file->sections = grow_array( file->sections, &file->alloc_sections,
                                           sizeof(file->sections[0]) ))) return -1;
    }
    if (!(section = HeapAlloc( GetProcessHeap(), 0, sizeof(*section) ))) return -1;
    section->name        = name;
    section->nb_lines    = 0;
    section->alloc_lines = sizeof(section->lines)/sizeof(section->lines[0]);
    file->sections[file->nb_sections] = section;
    return file->nb_sections++;
}

/* add a line to a given section */
static struct line *add_line( struct inf_file *file, int section_index )
{
    struct section *section;
    struct line *line;

    ASSERT( section_index >= 0 && section_index < file->nb_sections );

    section = file->sections[section_index];
    if (section->nb_lines == section->alloc_lines)  /* need to grow the section */
    {
        int size = sizeof(*section) - sizeof(section->lines) + 2*section->alloc_lines*sizeof(*line);
        if (!(section = HeapReAlloc( GetProcessHeap(), 0, section, size ))) return NULL;
        section->alloc_lines *= 2;
        file->sections[section_index] = section;
    }
    line = &section->lines[section->nb_lines++];
    line->first_field = file->nb_fields;
    line->nb_fields   = 0;
    line->key_field   = -1;
    return line;
}

/* retrieve a given line from section/line index */
static inline struct line *get_line( struct inf_file *file, unsigned int section_index,
                                     unsigned int line_index )
{
    struct section *section;

    if (section_index >= file->nb_sections) return NULL;
    section = file->sections[section_index];
    if (line_index >= section->nb_lines) return NULL;
    return &section->lines[line_index];
}

/* retrieve a given field from section/line/field index */
static struct field *get_field( struct inf_file *file, int section_index, int line_index,
                                int field_index )
{
    struct line *line = get_line( file, section_index, line_index );

    if (!line) return NULL;
    if (!field_index)  /* get the key */
    {
        if (line->key_field == -1) return NULL;
        return &file->fields[line->key_field];
    }
    field_index--;
    if (field_index >= line->nb_fields) return NULL;
    return &file->fields[line->first_field + field_index];
}

/* allocate a new field, growing the array if necessary */
static struct field *add_field( struct inf_file *file, const WCHAR *text )
{
    struct field *field;

    if (file->nb_fields >= file->alloc_fields)
    {
        if (!(file->fields = grow_array( file->fields, &file->alloc_fields,
                                         sizeof(file->fields[0]) ))) return NULL;
    }
    field = &file->fields[file->nb_fields++];
    field->text = text;
    return field;
}

/* retrieve the string substitution for a directory id */
static const WCHAR *get_dirid_subst( const struct inf_file *file, int dirid, unsigned int *len )
{
    const WCHAR *ret;

    if (dirid == DIRID_SRCPATH) return get_inf_dir( file, len );
    ret = DIRID_get_string( dirid );
    if (ret) *len = strlenW(ret);
    return ret;
}

/* retrieve the string substitution for a given string, or NULL if not found */
/* if found, len is set to the substitution length */
static const WCHAR *get_string_subst( const struct inf_file *file, const WCHAR *str, unsigned int *len,
                                      BOOL no_trailing_slash )
{
    static const WCHAR percent = '%';

    struct section *strings_section;
    struct line *line;
    struct field *field;
    unsigned int i, j;
    int dirid;
    WCHAR *dirid_str, *end;
    const WCHAR *ret = NULL;
    WCHAR StringLangId[13] = {'S','t','r','i','n','g','s','.',0};
    TCHAR Lang[5];

    if (!*len)  /* empty string (%%) is replaced by single percent */
    {
        *len = 1;
        return &percent;
    }
    if (file->strings_section == -1) goto not_found;
    strings_section = file->sections[file->strings_section];
    for (j = 0, line = strings_section->lines; j < strings_section->nb_lines; j++, line++)
    {
        if (line->key_field == -1) continue;
        if (strncmpiW( str, file->fields[line->key_field].text, *len )) continue;
        if (!file->fields[line->key_field].text[*len]) break;
    }
    if (j == strings_section->nb_lines || !line->nb_fields) goto not_found;
    field = &file->fields[line->first_field];
    GetLocaleInfo(LOCALE_SYSTEM_DEFAULT, LOCALE_ILANGUAGE, Lang, sizeof(Lang)/sizeof(TCHAR)); // get the current system locale for translated strings

    strcpyW(StringLangId + 8, Lang + 2);
    // now you have e.g. Strings.07 for german neutral translations
    for (i = 0; i < file->nb_sections; i++) // search in all sections
    {
        if (!strcmpiW(file->sections[i]->name,StringLangId)) // if the section is a Strings.* section
        {
            strings_section = file->sections[i]; // select this section for further use
            for (j = 0, line = strings_section->lines; j < strings_section->nb_lines; j++, line++) // process all lines in this section
            {
                if (line->key_field == -1) continue; // if no key then skip
                if (strncmpiW( str, file->fields[line->key_field].text, *len )) continue; // if wrong key name, then skip
                if (!file->fields[line->key_field].text[*len]) // if value exist
                {
                    field = &file->fields[line->first_field]; // then extract value and
                    break; // no more search necessary
                }
            }
        }
    }

    strcpyW(StringLangId + 8, Lang); // append the Language identifier from GetLocaleInfo
    // now you have e.g. Strings.0407 for german translations
    for (i = 0; i < file->nb_sections; i++) // search in all sections
    {
        if (!strcmpiW(file->sections[i]->name,StringLangId)) // if the section is a Strings.* section
        {
            strings_section = file->sections[i]; // select this section for further use
            for (j = 0, line = strings_section->lines; j < strings_section->nb_lines; j++, line++) // process all lines in this section
            {
                if (line->key_field == -1) continue; // if no key then skip
                if (strncmpiW( str, file->fields[line->key_field].text, *len )) continue; // if wrong key name, then skip
                if (!file->fields[line->key_field].text[*len]) // if value exist
                {
                    field = &file->fields[line->first_field]; // then extract value and
                    break; // no more search necessary
                }
            }
        }
    }
    *len = strlenW( field->text ); // set length
    ret = field->text; // return the english or translated string
    return ret;

 not_found:  /* check for integer id */
    if ((dirid_str = HeapAlloc( GetProcessHeap(), 0, (*len+1) * sizeof(WCHAR) )))
    {
        memcpy( dirid_str, str, *len * sizeof(WCHAR) );
        dirid_str[*len] = 0;
        dirid = strtolW( dirid_str, &end, 10 );
        if (!*end) ret = get_dirid_subst( file, dirid, len );
        if (no_trailing_slash && ret && *len && ret[*len - 1] == '\\') *len -= 1;
        HeapFree( GetProcessHeap(), 0, dirid_str );
        return ret;
    }
    return NULL;
}

/* do string substitutions on the specified text */
/* the buffer is assumed to be large enough */
/* returns necessary length not including terminating null */
static unsigned int PARSER_string_substW( const struct inf_file *file, const WCHAR *text,
                                          WCHAR *buffer, unsigned int size )
{
    const WCHAR *start, *subst, *p;
    unsigned int len, total = 0;
    BOOL inside = FALSE;

    if (!buffer) size = MAX_STRING_LEN + 1;
    for (p = start = text; *p; p++)
    {
        if (*p != '%') continue;
        inside = !inside;
        if (inside)  /* start of a %xx% string */
        {
            len = p - start;
            if (len > size - 1) len = size - 1;
            if (buffer) memcpy( buffer + total, start, len * sizeof(WCHAR) );
            total += len;
            size -= len;
            start = p;
        }
        else /* end of the %xx% string, find substitution */
        {
            len = p - start - 1;
            subst = get_string_subst( file, start + 1, &len, p[1] == '\\' );
            if (!subst)
            {
                subst = start;
                len = p - start + 1;
            }
            if (len > size - 1) len = size - 1;
            if (buffer) memcpy( buffer + total, subst, len * sizeof(WCHAR) );
            total += len;
            size -= len;
            start = p + 1;
        }
    }

    if (start != p) /* unfinished string, copy it */
    {
        len = p - start;
        if (len > size - 1) len = size - 1;
        if (buffer) memcpy( buffer + total, start, len * sizeof(WCHAR) );
        total += len;
    }
    if (buffer && size) buffer[total] = 0;
    return total;
}

/* do string substitutions on the specified text */
/* the buffer is assumed to be large enough */
/* returns necessary length not including terminating null */
static unsigned int PARSER_string_substA( const struct inf_file *file, const WCHAR *text,
                                          char *buffer, unsigned int size )
{
    WCHAR buffW[MAX_STRING_LEN+1];
    DWORD ret;

    unsigned int len = PARSER_string_substW( file, text, buffW, sizeof(buffW)/sizeof(WCHAR) );
    if (!buffer) RtlUnicodeToMultiByteSize( &ret, buffW, len * sizeof(WCHAR) );
    else
    {
        RtlUnicodeToMultiByteN( buffer, size-1, &ret, buffW, len * sizeof(WCHAR) );
        buffer[ret] = 0;
    }
    return ret;
}

/* push some string data into the strings buffer */
static WCHAR *push_string( struct inf_file *file, const WCHAR *string )
{
    WCHAR *ret = file->string_pos;
    strcpyW( ret, string );
    file->string_pos += strlenW( ret ) + 1;
    return ret;
}

/* push the current state on the parser stack */
static inline void push_state( struct parser *parser, enum parser_state state )
{
    ASSERT( parser->stack_pos < sizeof(parser->stack)/sizeof(parser->stack[0]) );
    parser->stack[parser->stack_pos++] = state;
}

/* pop the current state */
static inline void pop_state( struct parser *parser )
{
    ASSERT( parser->stack_pos );
    parser->state = parser->stack[--parser->stack_pos];
}

/* set the parser state and return the previous one */
static inline enum parser_state set_state( struct parser *parser, enum parser_state state )
{
    enum parser_state ret = parser->state;
    parser->state = state;
    return ret;
}

/* check if the pointer points to an end of file */
static inline BOOL is_eof( const struct parser *parser, const WCHAR *ptr )
{
    return (ptr >= parser->end || *ptr == CONTROL_Z);
}

/* check if the pointer points to an end of line */
static inline BOOL is_eol( const struct parser *parser, const WCHAR *ptr )
{
    return (ptr >= parser->end || *ptr == CONTROL_Z || *ptr == '\n');
}

/* push data from current token start up to pos into the current token */
static int push_token( struct parser *parser, const WCHAR *pos )
{
    int len = pos - parser->start;
    const WCHAR *src = parser->start;
    WCHAR *dst = parser->token + parser->token_len;

    if (len > MAX_FIELD_LEN - parser->token_len) len = MAX_FIELD_LEN - parser->token_len;

    parser->token_len += len;
    for ( ; len > 0; len--, dst++, src++) *dst = *src ? *src : ' ';
    *dst = 0;
    parser->start = pos;
    return 0;
}

/* add a section with the current token as name */
static int add_section_from_token( struct parser *parser )
{
    int section_index;

    if (parser->token_len > MAX_SECTION_NAME_LEN)
    {
        parser->error = ERROR_SECTION_NAME_TOO_LONG;
        return -1;
    }
    if ((section_index = find_section( parser->file, parser->token )) == -1)
    {
        /* need to create a new one */
        const WCHAR *name = push_string( parser->file, parser->token );
        if ((section_index = add_section( parser->file, name )) == -1)
        {
            parser->error = ERROR_NOT_ENOUGH_MEMORY;
            return -1;
        }
    }
    parser->token_len = 0;
    parser->cur_section = section_index;
    return section_index;
}

/* add a field containing the current token to the current line */
static struct field *add_field_from_token( struct parser *parser, BOOL is_key )
{
    struct field *field;
    WCHAR *text;

    if (!parser->line)  /* need to start a new line */
    {
        if (parser->cur_section == -1)  /* got a line before the first section */
        {
            parser->error = ERROR_EXPECTED_SECTION_NAME;
            return NULL;
        }
        if (!(parser->line = add_line( parser->file, parser->cur_section ))) goto error;
    }
    else ASSERT(!is_key);

    text = push_string( parser->file, parser->token );
    if ((field = add_field( parser->file, text )))
    {
        if (!is_key) parser->line->nb_fields++;
        else
        {
            /* replace first field by key field */
            parser->line->key_field = parser->line->first_field;
            parser->line->first_field++;
        }
        parser->token_len = 0;
        return field;
    }
 error:
    parser->error = ERROR_NOT_ENOUGH_MEMORY;
    return NULL;
}

/* close the current line and prepare for parsing a new one */
static void close_current_line( struct parser *parser )
{
    struct line *cur_line = parser->line;

    if (cur_line)
    {
        /* if line has a single field and no key, the field is the key too */
        if (cur_line->nb_fields == 1 && cur_line->key_field == -1)
            cur_line->key_field = cur_line->first_field;
    }
    parser->line = NULL;
}

/* handler for parser LINE_START state */
static const WCHAR *line_start_state( struct parser *parser, const WCHAR *pos )
{
    const WCHAR *p;

    for (p = pos; !is_eof( parser, p ); p++)
    {
        switch(*p)
        {
        case '\n':
            parser->line_pos++;
            close_current_line( parser );
            break;
        case ';':
            push_state( parser, LINE_START );
            set_state( parser, COMMENT );
            return p + 1;
        case '[':
            parser->start = p + 1;
            set_state( parser, SECTION_NAME );
            return p + 1;
        default:
            if (isspaceW(*p)) break;
            if (parser->cur_section != -1)
            {
                parser->start = p;
                set_state( parser, KEY_NAME );
                return p;
            }
            if (!parser->broken_line)
                parser->broken_line = parser->line_pos;
            break;
        }
    }
    close_current_line( parser );
    return NULL;
}

/* handler for parser SECTION_NAME state */
static const WCHAR *section_name_state( struct parser *parser, const WCHAR *pos )
{
    const WCHAR *p;

    for (p = pos; !is_eol( parser, p ); p++)
    {
        if (*p == ']')
        {
            push_token( parser, p );
            if (add_section_from_token( parser ) == -1) return NULL;
            push_state( parser, LINE_START );
            set_state( parser, COMMENT );  /* ignore everything else on the line */
            return p + 1;
        }
    }
    parser->error = ERROR_BAD_SECTION_NAME_LINE; /* unfinished section name */
    return NULL;
}

/* handler for parser KEY_NAME state */
static const WCHAR *key_name_state( struct parser *parser, const WCHAR *pos )
{
    const WCHAR *p, *token_end = parser->start;

    for (p = pos; !is_eol( parser, p ); p++)
    {
        if (*p == ',') break;
        switch(*p)
        {

         case '=':
            push_token( parser, token_end );
            if (!add_field_from_token( parser, TRUE )) return NULL;
            parser->start = p + 1;
            push_state( parser, VALUE_NAME );
            set_state( parser, LEADING_SPACES );
            return p + 1;
        case ';':
            push_token( parser, token_end );
            if (!add_field_from_token( parser, FALSE )) return NULL;
            push_state( parser, LINE_START );
            set_state( parser, COMMENT );
            return p + 1;
        case '"':
            push_token( parser, p );
            parser->start = p + 1;
            push_state( parser, KEY_NAME );
            set_state( parser, QUOTES );
            return p + 1;
        case '\\':
            push_token( parser, token_end );
            parser->start = p;
            push_state( parser, KEY_NAME );
            set_state( parser, EOL_BACKSLASH );
            return p;
        default:
            if (!isspaceW(*p)) token_end = p + 1;
            else
            {
                push_token( parser, p );
                push_state( parser, KEY_NAME );
                set_state( parser, TRAILING_SPACES );
                return p;
            }
            break;
        }
    }
    push_token( parser, token_end );
    set_state( parser, VALUE_NAME );
    return p;
}

/* handler for parser VALUE_NAME state */
static const WCHAR *value_name_state( struct parser *parser, const WCHAR *pos )
{
    const WCHAR *p, *token_end = parser->start;

    for (p = pos; !is_eol( parser, p ); p++)
    {
        switch(*p)
        {
        case ';':
            push_token( parser, token_end );
            if (!add_field_from_token( parser, FALSE )) return NULL;
            push_state( parser, LINE_START );
            set_state( parser, COMMENT );
            return p + 1;
        case ',':
            push_token( parser, token_end );
            if (!add_field_from_token( parser, FALSE )) return NULL;
            parser->start = p + 1;
            push_state( parser, VALUE_NAME );
            set_state( parser, LEADING_SPACES );
            return p + 1;
        case '"':
            push_token( parser, p );
            parser->start = p + 1;
            push_state( parser, VALUE_NAME );
            set_state( parser, QUOTES );
            return p + 1;
        case '\\':
            push_token( parser, token_end );
            parser->start = p;
            push_state( parser, VALUE_NAME );
            set_state( parser, EOL_BACKSLASH );
            return p;
        default:
            if (!isspaceW(*p)) token_end = p + 1;
            else
            {
                push_token( parser, p );
                push_state( parser, VALUE_NAME );
                set_state( parser, TRAILING_SPACES );
                return p;
            }
            break;
        }
    }
    push_token( parser, token_end );
    if (!add_field_from_token( parser, FALSE )) return NULL;
    set_state( parser, LINE_START );
    return p;
}

/* handler for parser EOL_BACKSLASH state */
static const WCHAR *eol_backslash_state( struct parser *parser, const WCHAR *pos )
{
    const WCHAR *p;

    for (p = pos; !is_eof( parser, p ); p++)
    {
        switch(*p)
        {
        case '\n':
            parser->line_pos++;
            parser->start = p + 1;
            set_state( parser, LEADING_SPACES );
            return p + 1;
        case '\\':
            continue;
        case ';':
            push_state( parser, EOL_BACKSLASH );
            set_state( parser, COMMENT );
            return p + 1;
        default:
            if (isspaceW(*p)) continue;
            push_token( parser, p );
            pop_state( parser );
            return p;
        }
    }
    parser->start = p;
    pop_state( parser );
    return p;
}

/* handler for parser QUOTES state */
static const WCHAR *quotes_state( struct parser *parser, const WCHAR *pos )
{
    const WCHAR *p;

    for (p = pos; !is_eol( parser, p ); p++)
    {
        if (*p == '"')
        {
            if (p+1 < parser->end && p[1] == '"')  /* double quotes */
            {
                push_token( parser, p + 1 );
                parser->start = p + 2;
                p++;
            }
            else  /* end of quotes */
            {
                push_token( parser, p );
                parser->start = p + 1;
                pop_state( parser );
                return p + 1;
            }
        }
    }
    push_token( parser, p );
    pop_state( parser );
    return p;
}

/* handler for parser LEADING_SPACES state */
static const WCHAR *leading_spaces_state( struct parser *parser, const WCHAR *pos )
{
    const WCHAR *p;

    for (p = pos; !is_eol( parser, p ); p++)
    {
        if (*p == '\\')
        {
            parser->start = p;
            set_state( parser, EOL_BACKSLASH );
            return p;
        }
        if (!isspaceW(*p)) break;
    }
    parser->start = p;
    pop_state( parser );
    return p;
}

/* handler for parser TRAILING_SPACES state */
static const WCHAR *trailing_spaces_state( struct parser *parser, const WCHAR *pos )
{
    const WCHAR *p;

    for (p = pos; !is_eol( parser, p ); p++)
    {
        if (*p == '\\')
        {
            set_state( parser, EOL_BACKSLASH );
            return p;
        }
        if (!isspaceW(*p)) break;
    }
    pop_state( parser );
    return p;
}

/* handler for parser COMMENT state */
static const WCHAR *comment_state( struct parser *parser, const WCHAR *pos )
{
    const WCHAR *p = pos;

    while (!is_eol( parser, p )) p++;
    pop_state( parser );
    return p;
}

static void free_inf_file( struct inf_file *file )
{
    unsigned int i;

    for (i = 0; i < file->nb_sections; i++) HeapFree( GetProcessHeap(), 0, file->sections[i] );
    HeapFree( GetProcessHeap(), 0, file->filename );
    HeapFree( GetProcessHeap(), 0, file->sections );
    HeapFree( GetProcessHeap(), 0, file->fields );
    HeapFree( GetProcessHeap(), 0, file->strings );
    HeapFree( GetProcessHeap(), 0, file );
}

/* parse a complete buffer */
static DWORD parse_buffer( struct inf_file *file, const WCHAR *buffer, const WCHAR *end,
                           UINT *error_line )
{
    static const WCHAR Strings[] = {'S','t','r','i','n','g','s',0};

    struct parser parser;
    const WCHAR *pos = buffer;

    parser.start       = buffer;
    parser.end         = end;
    parser.file        = file;
    parser.line        = NULL;
    parser.state       = LINE_START;
    parser.stack_pos   = 0;
    parser.cur_section = -1;
    parser.line_pos    = 1;
    parser.broken_line = 0;
    parser.error       = 0;
    parser.token_len   = 0;

    /* parser main loop */
    while (pos) pos = (parser_funcs[parser.state])( &parser, pos );

    /* trim excess buffer space */
    if (file->alloc_sections > file->nb_sections)
    {
        file->sections = HeapReAlloc( GetProcessHeap(), 0, file->sections,
                                      file->nb_sections * sizeof(file->sections[0]) );
        file->alloc_sections = file->nb_sections;
    }
    if (file->alloc_fields > file->nb_fields)
    {
        file->fields = HeapReAlloc( GetProcessHeap(), 0, file->fields,
                                    file->nb_fields * sizeof(file->fields[0]) );
        file->alloc_fields = file->nb_fields;
    }
    file->strings = HeapReAlloc( GetProcessHeap(), HEAP_REALLOC_IN_PLACE_ONLY, file->strings,
                                 (file->string_pos - file->strings) * sizeof(WCHAR) );

    if (parser.error)
    {
        if (error_line) *error_line = parser.line_pos;
        return parser.error;
    }

    /* find the [strings] section */
    file->strings_section = find_section( file, Strings );

    if (file->strings_section == -1 && parser.broken_line)
    {
        if (error_line) *error_line = parser.broken_line;
        return ERROR_EXPECTED_SECTION_NAME;
    }

    return 0;
}

/* append a child INF file to its parent list, in a thread-safe manner */
static void append_inf_file( struct inf_file *parent, struct inf_file *child )
{
    struct inf_file **ppnext = &parent->next;
    child->next = NULL;

    for (;;)
    {
        struct inf_file *next = InterlockedCompareExchangePointer( (void **)ppnext, child, NULL );
        if (!next) return;
        ppnext = &next->next;
    }
}

/***********************************************************************
 *            parse_file
 *
 * parse an INF file.
 */
static struct inf_file *parse_file( HANDLE handle, UINT *error_line, DWORD style )
{
    void *buffer;
    DWORD err = 0;
    struct inf_file *file;

    DWORD size = GetFileSize( handle, NULL );
    HANDLE mapping = CreateFileMappingW( handle, NULL, PAGE_READONLY, 0, size, NULL );
    if (!mapping) return NULL;
    buffer = MapViewOfFile( mapping, FILE_MAP_READ, 0, 0, size );
    NtClose( mapping );
    if (!buffer) return NULL;

    if (!(file = HeapAlloc( GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*file) )))
    {
        err = ERROR_NOT_ENOUGH_MEMORY;
        goto done;
    }

    /* we won't need more strings space than the size of the file,
     * so we can preallocate it here
     */
    if (!(file->strings = HeapAlloc( GetProcessHeap(), 0, size * sizeof(WCHAR) )))
    {
        err = ERROR_NOT_ENOUGH_MEMORY;
        goto done;
    }
    file->string_pos = file->strings;
    file->strings_section = -1;

    if (!RtlIsTextUnicode( buffer, size, NULL ))
    {
        static const BYTE utf8_bom[3] = { 0xef, 0xbb, 0xbf };
        WCHAR *new_buff;
        UINT codepage = CP_ACP;
        UINT offset = 0;

        if (size > sizeof(utf8_bom) && !memcmp( buffer, utf8_bom, sizeof(utf8_bom) ))
        {
            codepage = CP_UTF8;
            offset = sizeof(utf8_bom);
        }

        if ((new_buff = HeapAlloc( GetProcessHeap(), 0, size * sizeof(WCHAR) )))
        {
            DWORD len = MultiByteToWideChar( codepage, 0, (char *)buffer + offset,
                                             size - offset, new_buff, size );
            err = parse_buffer( file, new_buff, new_buff + len, error_line );
            HeapFree( GetProcessHeap(), 0, new_buff );
        }
    }
    else
    {
        WCHAR *new_buff = buffer;
        /* UCS-16 files should start with the Unicode BOM; we should skip it */
        if (*new_buff == 0xfeff)
            new_buff++;
        err = parse_buffer( file, new_buff, (WCHAR *)((char *)buffer + size), error_line );
    }

    if (!err)  /* now check signature */
    {
        int version_index = find_section( file, Version );
        if (version_index != -1)
        {
            struct line *line = find_line( file, version_index, Signature );
            if (line && line->nb_fields > 0)
            {
                struct field *field = file->fields + line->first_field;
                if (!strcmpiW( field->text, Chicago )) goto done;
                if (!strcmpiW( field->text, WindowsNT )) goto done;
                if (!strcmpiW( field->text, Windows95 )) goto done;
            }
        }
        if (error_line) *error_line = 0;
        if (style & INF_STYLE_WIN4) err = ERROR_WRONG_INF_STYLE;
    }

 done:
    UnmapViewOfFile( buffer );
    if (err)
    {
        if (file) free_inf_file( file );
        SetLastError( err );
        file = NULL;
    }
    return file;
}

/***********************************************************************
 *            PARSER_get_inf_filename
 *
 * Retrieve the filename of an inf file.
 */
const WCHAR *PARSER_get_inf_filename( HINF hinf )
{
    struct inf_file *file = hinf;
    return file->filename;
}

/***********************************************************************
 *            PARSER_get_src_root
 *
 * Retrieve the source directory of an inf file.
 */
WCHAR *PARSER_get_src_root( HINF hinf )
{
    unsigned int len;
    const WCHAR *dir = get_inf_dir( hinf, &len );
    WCHAR *ret = HeapAlloc( GetProcessHeap(), 0, (len + 1) * sizeof(WCHAR) );
    if (ret)
    {
        memcpy( ret, dir, len * sizeof(WCHAR) );
        ret[len] = 0;
    }
    return ret;
}

/***********************************************************************
 *            PARSER_get_dest_dir
 *
 * retrieve a destination dir of the form "dirid,relative_path" in the given entry.
 * returned buffer must be freed by caller.
 */
WCHAR *PARSER_get_dest_dir( INFCONTEXT *context )
{
    const WCHAR *dir;
    WCHAR *ptr, *ret;
    INT dirid;
    unsigned int len1;
    DWORD len2;

    if (!SetupGetIntField( context, 1, &dirid )) return NULL;
    if (!(dir = get_dirid_subst( context->Inf, dirid, &len1 ))) return NULL;
    if (!SetupGetStringFieldW( context, 2, NULL, 0, &len2 )) len2 = 0;
    if (!(ret = HeapAlloc( GetProcessHeap(), 0, (len1+len2+1) * sizeof(WCHAR) ))) return NULL;
    memcpy( ret, dir, len1 * sizeof(WCHAR) );
    ptr = ret + len1;
    if (len2 && ptr > ret && ptr[-1] != '\\') *ptr++ = '\\';
    if (!SetupGetStringFieldW( context, 2, ptr, len2, NULL )) *ptr = 0;
    return ret;
}

#else

BOOL WINAPI pAToI(PWCHAR IntFieldString, INT* OutValue)
{
    PWCHAR pChar;
    WCHAR Char;
    UINT HexCount;
    UINT Number;
    INT TestValue;
    INT Value;
    INT Base;
    BOOL IsNegative;

    if (!IntFieldString)
    {
        ERR("pAToI: ERROR_INVALID_PARAMETER\n");
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    pChar = IntFieldString;

    IsNegative = FALSE;
    if (pChar[0] == '-')
    {
        IsNegative = TRUE;
        pChar++;
    }
    else if (pChar[0] == '+')
    {
        pChar++;
    }

    if (pChar[0] == '0' && (pChar[1] == 'x' || pChar[1] == 'X'))
    {
        Base = 16;
        pChar += 2;
    }
    else
    {
        Base = 10;
    }

    Value = 0;
    TestValue = 0;
    HexCount = 0;

    while (TRUE)
    {
        if (pChar[0] == 0)
            break;

        Char = pChar[0];

        if (Char >= '0' && Char <= '9')
        {
            Number = (Char - 0x30);
        }
        else
        {
            if (Base != 16)
            {
                break;
            }

            if (Char >= 0x61 && Char <= 0x66)
            {
                Number = (Char - 0x57);
            }
            else if (Char >= 0x41 && Char <= 0x46)
            {
                Number = (Char - 0x37);
            }
            else
            {
                ERR("pAToI: IntFieldString %X, %X, %X, %X, %X\n", IntFieldString, IntFieldString[0], IntFieldString[1], IntFieldString[2], IntFieldString[3]);
                break;
            }
        }

        Value = ((Base * Value) + Number);

        if (Base == 16)
        {
            HexCount++;

            if (HexCount > 8)
            {
                ERR("pAToI: Value %X, HexCount %X\n", Value, HexCount);
                break;
            }
        }
        else
        {
            if (Value < TestValue)
            {
                ERR("pAToI: Value %X, TestValue %X\n", Value, TestValue);
                break;
            }

            TestValue = Value;
        }

        pChar++;
    }

    if (pChar[0])
    {
        ERR("pAToI: ERROR_INVALID_DATA\n");
        SetLastError(ERROR_INVALID_DATA);
        return FALSE;
    }

    if (IsNegative)
        Value = -Value;

    *OutValue = Value;

    return TRUE;
}

BOOL WINAPI pSetupFileExists(LPCWSTR FileName, WIN32_FIND_DATAW* OutFindData)
{
    WIN32_FIND_DATAW FindData;
    HANDLE Handle;
    DWORD Err;
    UINT Mode = SetErrorMode(1);

    Handle = FindFirstFileW(FileName, &FindData);
    if (Handle == INVALID_HANDLE_VALUE)
    {
        Err = GetLastError();
        ERR("pSetupFileExists: Err %X for '%S'\n", Err, FileName);
        goto Exit;
    }

    FindClose(Handle);

    if (OutFindData)
        CopyMemory(OutFindData, &FindData, sizeof(*OutFindData));

    Err = ERROR_SUCCESS;

Exit:

    SetErrorMode(Mode);

    ERR("pSetupFileExists: ret %X for '%S'\n", (Err == ERROR_SUCCESS), FileName);

    SetLastError(Err);
    return (Err == ERROR_SUCCESS);
}

DWORD WINAPI SearchForInfFile(PCWSTR FileName, PWIN32_FIND_DATAW FindData, DWORD SearchType, PWCHAR OutInfName, DWORD MaxPathSize, DWORD* OutPathSize)
{
    WCHAR NameBuffer[MAX_PATH];
    PWSTR InfFilePath;
    LPCWSTR SearchList;
    LPCWSTR Current;
    DWORD PathSize;
    DWORD Err;
    BOOL IsFree;

    ERR("SearchForInfFile: '%S', %X, %X\n", FileName, SearchType, MaxPathSize);

    if (SearchType == INFINFO_INF_PATH_LIST_SEARCH)
    {
        SearchList = InfSearchPaths;
        IsFree = FALSE;
    }
    else
    {
        SearchList = AllocAndReturnDriverSearchList(SearchType);
        if (!SearchList)
        {
            ERR("SearchForInfFile: ERROR_NOT_ENOUGH_MEMORY\n");
            return ERROR_NOT_ENOUGH_MEMORY;
        }

        IsFree = TRUE;
    }

    InfFilePath = NULL;
    Err = ERROR_SUCCESS;

    for (Current = SearchList; *Current; Current += (lstrlenW(Current) + 1))
    {
        lstrcpyW(NameBuffer, Current);
        pSetupConcatenatePaths(NameBuffer, FileName, 260, &PathSize);

        if (pSetupFileExists(NameBuffer, FindData))
        {
            if (!(FindData->dwFileAttributes & 0x10))
            {
                InfFilePath = NameBuffer;
                break;
            }

            continue;
        }

        Err = GetLastError();

        if (Err != ERROR_NO_MORE_FILES && Err != ERROR_FILE_NOT_FOUND && Err != ERROR_PATH_NOT_FOUND)
        {
            ERR("SearchForInfFile: Err %X\n", Err);
            break;
        }

        Err = ERROR_SUCCESS;
    }

    if (IsFree)
        MyFree((PVOID)SearchList);//pSetupFree

    if (Err != ERROR_SUCCESS)
    {
        ERR("SearchForInfFile: Err %X\n", Err);
        return Err;
    }

    if (!InfFilePath)
    {
        ERR("SearchForInfFile: ERROR_FILE_NOT_FOUND\n");
        return ERROR_FILE_NOT_FOUND;
    }

    if (OutPathSize)
        *OutPathSize = PathSize;

    if (PathSize > MaxPathSize)
    {
        ERR("SearchForInfFile: ERROR_INSUFFICIENT_BUFFER\n");
        return ERROR_INSUFFICIENT_BUFFER;
    }

    CopyMemory(OutInfName, InfFilePath, (PathSize * sizeof(WCHAR)));

    return ERROR_SUCCESS;
}

BOOL WINAPI pSetupInfIsFromOemLocation(LPCWSTR InfPath, BOOL IsInfDirectory)
{
    LPCWSTR FileName;
    LPCWSTR PrevChar;
    LPCWSTR Paths;
    DWORD PathLength;
    DWORD DirLength;

    FileName = pSetupGetFileTitle(InfPath);
    PrevChar = CharPrevW(InfPath, FileName);

    if (*PrevChar == '\\')
    {
        if (((((DWORD_PTR)PrevChar - (DWORD_PTR)InfPath) & 0xFFFFFFFE) != (2 * sizeof(WCHAR)) ||
            *CharNextW(InfPath) != ':'))
        {
            FileName = PrevChar;
        }
    }

    DirLength = (FileName - InfPath);

    if (IsInfDirectory)
        Paths = InfDirectory;
    else
        Paths = InfSearchPaths;

    while (TRUE)
    {
        PathLength = lstrlenW(Paths);

        if (DirLength == PathLength && !_wcsnicmp(Paths, InfPath, PathLength))
        {
            TRACE("pSetupInfIsFromOemLocation: ret FALSE\n");
            return FALSE;
        }

        if (IsInfDirectory)
            break;

        Paths += (PathLength + 1);
        if (!Paths[0])
            break;
    }

    ERR("pSetupInfIsFromOemLocation: ret TRUE for '%S'\n", InfPath);
    return TRUE;
}

VOID WINAPI InfSourcePathFromFileName(LPCWSTR FileName, PWSTR* OutInfSourcePath, BOOL* OutIsCacheEnabled)
{
    WCHAR Buffer[260];
    PWCHAR pChar;

    ERR("InfSourcePathFromFileName: '%S'\n", FileName);

    if (OutInfSourcePath)
        *OutInfSourcePath = NULL;

    if (!pSetupInfIsFromOemLocation(FileName, FALSE))
    {
        *OutIsCacheEnabled = TRUE;
        return;
    }

    *OutIsCacheEnabled = FALSE;

    if (!OutInfSourcePath)
        return;

    lstrcpy(Buffer, FileName);
    pChar = (PWCHAR)pSetupGetFileTitle(Buffer);

    //ERR("InfSourcePathFromFileName: '%S', '%S' (%X)\n", Buffer, pChar, (pChar - Buffer));

    if ((pChar - Buffer) == 3 && Buffer[1] == ':')
    {
        *pChar = 0;
    }
    else
    {
        if (pChar > Buffer)
        {
            if (*CharPrev(Buffer, pChar) == '\\')
                pChar--;
        }

        *pChar = 0;
    }

    if (!lstrcmpi(Buffer, OsDirectory) || //WindowsDirectory
        !lstrcmpi(Buffer, InfDirectory) ||
        !lstrcmpi(Buffer, SystemDirectory)) /* ||
        !lstrcmpi(Buffer, System16Directory))*/
    {
        return;
    }

    *OutInfSourcePath = pSetupDuplicateString(Buffer);//TrackedDuplicateString
}

PSTRING_TABLE WINAPI InitializeStringTableFromPNF(PPNF_HEADER PnfHeader, DWORD Locale)
{
    return _pSpUtilsStringTableInitializeFromMemoryMappedFile(Add2Ptr(PnfHeader, PnfHeader->OffsetToStringTableDataBlock),
                                                              PnfHeader->StringTableBlockSize,
                                                              Locale,
                                                              0);
}

BOOL WINAPI pSetupApplyExtension(PWCHAR ShortFileName, PWCHAR Extension, PWCHAR* OutFileName)
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    return 0;
}

DWORD WINAPI pSetupGetOsLoaderDriveAndPath(BOOL IsDrive, PWCHAR Buffer, DWORD BufferLength, DWORD* OutPathLength)
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    return 0;
}

BOOL WINAPI LoadPrecompiledInf(PCWSTR FileName, PFILETIME FileTime, PWCHAR OsLoaderPath, DWORD Locale, DWORD Flags, PVOID LogContext,
                               PINF_FILE* OutInfFile, PWCHAR* InfSourcePathToMigrate, DWORD* InfSourcePathToMigrateMediaType, PWCHAR* InfOriginalNameToMigrate)
{
    PSP_ALTPLATFORM_INFO_V2 AltPlatformInfo;
    PPNF_HEADER PnfHeader;
    PPNF_HEADER FileBase;
    PINF_FILE InfFile;
    PWCHAR EndFileTitle;
    PCWSTR FileTitle;
    PWCHAR ShortFileName;
    PWCHAR pChar;
    PWCHAR CatFileName;
    WCHAR Buffer[260];
    HANDLE MapFile;
    HANDLE File;
    PCHAR OriginalInfName;
    PCHAR SourcePath;
    PCHAR EndFile;
    LONG CompareResult;
    DWORD Offset;
    DWORD FilenameSize;
    DWORD FileSize;
    DWORD Len;
    DWORD Err;
    BOOL IsSyncAccess;
    BOOL MinorVer1FieldsAvailable;
    BOOL Result = FALSE;

    ERR("LoadPrecompiledInf: '%S', '%S', %X, %X\n", FileName, OsLoaderPath, Locale, Flags);

    ASSERT((InfSourcePathToMigrate && InfSourcePathToMigrateMediaType && InfOriginalNameToMigrate) ||
          !(InfSourcePathToMigrate || InfSourcePathToMigrateMediaType || InfOriginalNameToMigrate));

    if (InfSourcePathToMigrate)
    {
        *InfSourcePathToMigrateMediaType = 0;
        *InfSourcePathToMigrate = NULL;
        *InfOriginalNameToMigrate = NULL;
    }

    lstrcpynW(Buffer, FileName, 260);

    FileTitle = pSetupGetFileTitle(Buffer);
    EndFileTitle = wcsrchr(FileTitle, '.');

    if (!EndFileTitle)
        EndFileTitle = &Buffer[lstrlenW(Buffer)];

    lstrcpynW(EndFileTitle, L".PNF", 260 - (EndFileTitle - Buffer));

    Err = pSetupOpenAndMapFileForRead(Buffer, &FileSize, &File, &MapFile, (LPVOID *)&FileBase);
    if (Err != ERROR_SUCCESS)
    {
        ERR("LoadPrecompiledInf: Err %X\n", Err);
        SetLastError(Err);
        return FALSE;
    }

    InfFile = NULL;
    IsSyncAccess = FALSE;
    MinorVer1FieldsAvailable = TRUE;
    PnfHeader = FileBase;
    EndFile = Add2Ptr(FileBase, FileSize);

    //_SEH2_TRY

    if ((BYTE)HIBYTE(FileBase->Ver) != 1)
    {
        ERR("LoadPrecompiledInf: Error. (%X)\n", (BYTE)HIBYTE(FileBase->Ver));

        //if (LogContext)
        //    pSetupWriteLogEntry(LogContext, 32, 0xEFC2, 0, FileTitle, 1, (BYTE)HIBYTE(FileBase->Ver));

        goto Finish;
    }

    if (LOBYTE(FileBase->Ver) != 1)
    {
        ERR("LoadPrecompiledInf: MinorVer %X\n", LOBYTE(FileBase->Ver));

        //if (LogContext)
        //    pSetupWriteLogEntry(LogContext, 32, 0xEFC3, 0, FileTitle, 1, LOBYTE(FileBase->Ver));

        if (LOBYTE(PnfHeader->Ver) < 1)
            MinorVer1FieldsAvailable = 0;
    }

    CompareResult = CompareFileTime(FileTime, &PnfHeader->FileTime);
    if (CompareResult != 0 && !(Flags & 0x40))
    {
        ERR("LoadPrecompiledInf: Error. (%X)\n", CompareResult);
        //pSetupWriteLogEntry(LogContext, 0x20, 0xEFC4, 0, FileTitle);
        goto Finish;
    }

    if (!(PnfHeader->Flags & 1))
    {
        //pSetupWriteLogEntry(LogContext, 32, 0xEFC5, 0, FileTitle);

        if (!MinorVer1FieldsAvailable)
        {
            ERR("LoadPrecompiledInf: MinorVer1FieldsAvailable is 0\n");
            goto Finish;
        }

        if (!InfSourcePathToMigrate)
        {
            ERR("LoadPrecompiledInf: InfSourcePathToMigrate is NULL\n");
            goto Finish;
        }

        if (PnfHeader->OriginalInfNameLen)
        {
            OriginalInfName = Add2Ptr(FileBase, PnfHeader->OriginalInfNameLen);

            if ((DWORD_PTR)EndFile < ((DWORD_PTR)(OriginalInfName + (strlen(OriginalInfName + 1)))))
            {
                ERR("LoadPrecompiledInf: Error. (%X %X %X)\n", EndFile, OriginalInfName, (strlen(OriginalInfName + 1)));
                goto Finish;
            }

            *InfOriginalNameToMigrate = pSetupMultiByteToUnicode(OriginalInfName, 0);
            if (!*InfOriginalNameToMigrate)
            {
                ERR("LoadPrecompiledInf: *InfOriginalNameToMigrate is NULL\n");
                goto Finish;
            }
        }

        if (PnfHeader->SourcePathLen)
        {
            SourcePath = Add2Ptr(FileBase, PnfHeader->SourcePathLen);
            if ((DWORD_PTR)EndFile < ((DWORD_PTR)(SourcePath + (strlen(SourcePath + 1)))))
            {
                ERR("LoadPrecompiledInf: Error. (%X %X %X)\n", EndFile, SourcePath, (strlen(SourcePath + 1)));
                goto Finish;
            }

            *InfSourcePathToMigrate = pSetupMultiByteToUnicode(SourcePath, 0);
            if (*InfSourcePathToMigrate)
                *InfSourcePathToMigrateMediaType = ((PnfHeader->Flags & 4) ? 2: 1);
        }
        else
        {
            if (PnfHeader->Flags & 4)
                *InfSourcePathToMigrateMediaType = 2;
        }

        goto Finish;
    }

    if (PnfHeader->SubstValueCount)
    {
        Offset = (PnfHeader->OffsetToSubstList + (PnfHeader->SubstValueCount * sizeof(STRINGSUBST_NODE)));
    }
    else if (MinorVer1FieldsAvailable)
    {
        if (PnfHeader->OriginalInfNameLen)
        {
            Len = (wcslen((PWCHAR)((DWORD_PTR)FileBase + PnfHeader->OriginalInfNameLen)) + 1);
            Offset = (PnfHeader->OriginalInfNameLen + (Len * sizeof(WCHAR)));
        }
        else if (PnfHeader->SourcePathLen)
        {
            Len = (wcslen((PWCHAR)((DWORD_PTR)FileBase + PnfHeader->SourcePathLen)) + 1);
            Offset = (PnfHeader->SourcePathLen + (Len * sizeof(WCHAR)));
        }
        else
        {
            Offset = (PnfHeader->OffsetToValueBlock + PnfHeader->InfValueBlockSize);
        }
    }
    else
    {
        Offset = (PnfHeader->OffsetToValueBlock + PnfHeader->InfValueBlockSize);
    }

    if ((DWORD_PTR)EndFile < ((DWORD_PTR)FileBase + Offset))
    {
        ERR("LoadPrecompiledInf: Error. (%X %X %X)\n", EndFile, FileBase, Offset);
        //pSetupWriteLogEntry(LogContext, 0x10, 0xEFC1, 0, FileTitle);
        goto Finish;
    }

    if (CompareResult != 0)
    {
        ERR("LoadPrecompiledInf: Error. (%X)\n", CompareResult);
        ASSERT(Flags & 0x40);//LDINF_FLAG_ALWAYS_GET_SRCPATH
        //pSetupWriteLogEntry(LogContext, 48, 0xEFC6, 0, FileTitle);
        goto Verify;
    }

    if (!(Flags & 8) && PnfHeader->Locale != Locale)
    {
        ERR("LoadPrecompiledInf: Error. (%X %X)\n", PnfHeader->Locale, Locale);
        //pSetupWriteLogEntry(LogContext, 32, 61383, 0, FileTitle, Locale, (DWORD_PTR)PnfHeader->Locale);
        goto Verify;
    }

    if (lstrcmpiW((PWCHAR)((DWORD_PTR)FileBase + PnfHeader->OffsetToOsPath), OsDirectory))//WindowsDirectory
    {
        ERR("LoadPrecompiledInf: Error\n");
        //pSetupWriteLogEntry(LogContext, 32, 61384, 0, FileTitle, WindowsDirectory, (DWORD_PTR)FileBase + PnfHeader->OffsetToOsPath);
        goto Verify;
    }

    if (PnfHeader->OsLoaderPathLen && !(Flags & 4))
    {
        if (!OsLoaderPath)
        {
            ERR("LoadPrecompiledInf: FIXME\n");
            ASSERT(0);
          #if 0
            if (pSetupGetOsLoaderDriveAndPath(0, Buffer, 260, 0))
            {
                //pSetupWriteLogEntry(LogContext, 32, 61385, 0, FileTitle, L"?", (DWORD_PTR)FileBase + PnfHeader->OsLoaderPathLen);
                goto Verify;
            }
          #endif

            OsLoaderPath = Buffer;
        }

        if (lstrcmpiW((PWCHAR)((DWORD_PTR)FileBase + PnfHeader->OsLoaderPathLen), OsLoaderPath))
        {
            ERR("LoadPrecompiledInf: Error\n");
            //pSetupWriteLogEntry(LogContext, 32, 61385, 0, FileTitle, OsLoaderPath, (DWORD_PTR)FileBase + PnfHeader->OsLoaderPathLen);
            goto Verify;
        }
    }

    if (!(PnfHeader->Flags & 0x100))
    {
        ERR("LoadPrecompiledInf: '%S' migrate: Signature needs to be checked for ranking\n", FileTitle);
        //pSetupWriteLogEntry(LogContext, 48, 0xEFCA, 0, FileTitle);
        goto Verify;
    }

    if (OsVersionInfo.dwPlatformId != VER_PLATFORM_WIN32_NT) // OSVersionInfo
    {
        if (PnfHeader->Flags & 0x80)
        {
            ERR("LoadPrecompiledInf: '%S' migrate: Product suite changed.\n", FileTitle);
           //pSetupWriteLogEntry(LogContext, 48, 0xEFDB, 0, FileTitle);
            goto Verify;
        }
    }
    else
    {
        // (OsVersionInfo.dwPlatformId == VER_PLATFORM_WIN32_NT)

        if (!(PnfHeader->Flags & 0x80) || HIWORD(PnfHeader->Flags) != OsVersionInfo.wSuiteMask)
        {
            ERR("LoadPrecompiledInf: '%S' migrate: Product suite changed.\n", FileTitle);
            //pSetupWriteLogEntry(LogContext, 48, 0xEFDB, 0, FileTitle);
            goto Verify;
        }
    }

    if (PnfHeader->HashArraySize != 509)
    {
        ERR("LoadPrecompiledInf: '%S' migrate: String hash bucket count changed from 509 to %d\n", FileTitle, PnfHeader->HashArraySize);
        //pSetupWriteLogEntry(LogContext, 32, 0xEFCB, 0, FileTitle, 509, (DWORD_PTR)PnfHeader->HashArraySize);
        goto Verify;
    }

    InfFile = MyMalloc(sizeof(*InfFile));//MyDebugMalloc('fniL')
    if (!InfFile)
    {
        ERR("LoadPrecompiledInf: MyMalloc() is failed\n");
        goto Verify;
    }
    ZeroMemory(InfFile, sizeof(*InfFile));

    InfFile->StringTable = InitializeStringTableFromPNF(PnfHeader, Locale);
    if (!InfFile->StringTable)
    {
        ERR("LoadPrecompiledInf: StringTable is NULL\n");
        goto Verify;
    }

  #if 0
    InfFile->LogContext = 0;
    if (InheritLogContext(LogContext, &InfFile->LogContext))
    {
        goto Verify;
    }
  #endif

    if (!InitPrivateResource(&InfFile->PrivateResource))
    {
        ERR("LoadPrecompiledInf: InitPrivateResource() is failed\n");
        goto Verify;
    }

    IsSyncAccess = TRUE;

    InfFile->Tag = '$fnI';
    InfFile->File = File;
    InfFile->MapFile = MapFile;
    InfFile->FileViewBase = FileBase;

    InfFile->SectionCount = PnfHeader->SectionCount;

    InfFile->SectionBlockSize = PnfHeader->InfSectionBlockSize;
    InfFile->SectionBlock = Add2Ptr(FileBase, PnfHeader->OffsetToSectionBlock);

    InfFile->LineBlockSize = PnfHeader->InfLineBlockSize;
    InfFile->LineBlock = Add2Ptr(FileBase, PnfHeader->OffsetToLineBlock);

    InfFile->ValueBlockSize = PnfHeader->InfValueBlockSize;
    InfFile->ValueBlock = Add2Ptr(FileBase, PnfHeader->OffsetToValueBlock);

    InfFile->InfStyle = PnfHeader->InfStyle;
    InfFile->HasStrings = (PnfHeader->Flags & 2);

    if (PnfHeader->Flags & 8)
        InfFile->Flags |= 1;

    if (PnfHeader->Flags & 0x20)
        InfFile->Flags |= 2;

    if (PnfHeader->Flags & 0x40)
        InfFile->Flags |= 4;

    InfFile->Locale = PnfHeader->Locale;

    InfFile->VersionBlock.FileTime = *FileTime;
    InfFile->VersionBlock.DatumCount = PnfHeader->DatumCount;
    InfFile->VersionBlock.DataSize = PnfHeader->InfVersionDataSize;
    InfFile->VersionBlock.DataBlock = Add2Ptr(FileBase, PnfHeader->OffsetToVersionDataBlock);

    FilenameSize = ((lstrlenW(FileName) + 1) * sizeof(WCHAR));
    InfFile->VersionBlock.FilenameSize = FilenameSize;

    CopyMemory(InfFile->VersionBlock.Filename, FileName, FilenameSize);

    if (PnfHeader->OsLoaderPathLen)
        InfFile->OsLoaderPath = Add2Ptr(FileBase, PnfHeader->OsLoaderPathLen);

    ASSERT(MinorVer1FieldsAvailable);

    InfFile->MediaType = 1;

    if (PnfHeader->SourcePathLen)
        InfFile->SourcePath = Add2Ptr(FileBase, PnfHeader->SourcePathLen);

    if (PnfHeader->Flags & 4)
        InfFile->MediaType = 2;

    if (PnfHeader->OriginalInfNameLen)
        InfFile->OriginalInfName = Add2Ptr(FileBase, PnfHeader->OriginalInfNameLen);

    if (PnfHeader->SubstValueCount)
    {
        InfFile->SubstValueCount = PnfHeader->SubstValueCount;
        InfFile->SubstListHead = Add2Ptr(FileBase, PnfHeader->OffsetToSubstList);
    }

    Result = TRUE;

Verify:

    if (Result)
        goto Finish;

    if (!InfSourcePathToMigrate)
    {
        ERR("LoadPrecompiledInf: InfSourcePathToMigrate is NULL\n");
        goto Finish;
    }

    if (!MinorVer1FieldsAvailable)
    {
        ERR("LoadPrecompiledInf: MinorVer1FieldsAvailable is 0\n");
        goto Finish;
    }

    ASSERT(OsVersionInfo.dwPlatformId == VER_PLATFORM_WIN32_NT); // 2

    if ((Flags & 0x40) &&
        !(PnfHeader->Flags & 0x80) &&
        !PnfHeader->OriginalInfNameLen &&
        !PnfHeader->SourcePathLen &&
        !pSetupInfIsFromOemLocation(FileName, 1))
    {
        CatFileName = 0;
        AltPlatformInfo = 0;

        pChar = ShortFileName = (PWCHAR)pSetupGetFileTitle(FileName);

        if (_wcsnicmp(pChar, L"OEM", 3))
        {
            goto Finish;
        }

        pChar += 3;

        if (*pChar == '.')
        {
            goto Finish;
        }

        while (*pChar >= '0' && *pChar <= '9')
            pChar++;

        if ((pChar - ShortFileName) > 7)
        {
            goto Finish;
        }

        if (_wcsicmp(pChar, L".INF"))
        {
            goto Finish;
        }

        //pSetupWriteLogEntry(LogContext, 48, 0xEFDC, 0, FileTitle);
        ERR("LoadPrecompiledInf: '%S' has no source information, checking to see if it has a catalog.\n", FileTitle);

        if (!pSetupApplyExtension(ShortFileName, L".CAT", &CatFileName))
            CatFileName = 0;

        AltPlatformInfo = MyMalloc(sizeof(*AltPlatformInfo));//MyDebugMalloc()
        if (!AltPlatformInfo)
        {
            ERR("LoadPrecompiledInf: MyMalloc() is failed\n");
            goto Finish;
        }
        ZeroMemory(AltPlatformInfo, sizeof(*AltPlatformInfo));

        AltPlatformInfo->cbSize = sizeof(*AltPlatformInfo);
        AltPlatformInfo->Platform = 2;
        AltPlatformInfo->Flags = 1;
        AltPlatformInfo->MajorVersion = 5;
        AltPlatformInfo->MinorVersion = 1;
        AltPlatformInfo->ProcessorArchitecture = 0;
        AltPlatformInfo->FirstValidatedMajorVersion = 0;
        AltPlatformInfo->FirstValidatedMinorVersion = 0;

        ERR("LoadPrecompiledInf: FIXME\n");
        ASSERT(0);
      #if 0
        Err = _VerifyFile(LogContext,
                          0,
                          0,
                          CatFileName,
                          0,
                          0,
                          ShortFileName,
                          FileName,
                          0,
                          0,
                          0,
                          AltPlatformInfo,
                          0x13,
                          0,
                          0,
                          0,
                          0);

        FlushWVTCache();
      #endif

        if (CatFileName)
            MyFree(CatFileName);//pSetupFree

        MyFree(AltPlatformInfo);//pSetupFree

        if (Err != ERROR_SUCCESS)
        {
            ERR("LoadPrecompiledInf: Err %X\n", Err);
            goto Finish;
        }

        *InfSourcePathToMigrate = pSetupDuplicateString(L"A:\\");//TrackedDuplicateString
        if (*InfSourcePathToMigrate)
        {
            *InfOriginalNameToMigrate = pSetupDuplicateString(L"OEM.INF");//TrackedDuplicateString
            if (*InfOriginalNameToMigrate)
            {
                *InfSourcePathToMigrateMediaType = 1;
                //pSetupWriteLogEntry(LogContext, 32, 0xEFDD, 0, FileTitle);
            }
            else
            {
                MyFree(*InfSourcePathToMigrate);//pSetupFree
                *InfSourcePathToMigrate = 0;
            }
        }

        goto Finish;
    }

    if (PnfHeader->OriginalInfNameLen)
    {
        *InfOriginalNameToMigrate = pSetupDuplicateString((PWCHAR)((DWORD_PTR)FileBase + PnfHeader->OriginalInfNameLen));//TrackedDuplicateString
        if (*InfOriginalNameToMigrate == 0)
        {
            ERR("LoadPrecompiledInf: *InfOriginalNameToMigrate is NULL\n");
            goto Finish;
        }
    }

    if (PnfHeader->SourcePathLen)
    {
        *InfSourcePathToMigrate = pSetupDuplicateString((PWCHAR)((DWORD_PTR)FileBase + PnfHeader->SourcePathLen));//TrackedDuplicateString
        if (*InfSourcePathToMigrate)
            *InfSourcePathToMigrateMediaType = ((PnfHeader->Flags & 4) ? 2 : 1);

        goto Finish;
    }

    if (PnfHeader->Flags & 4)
        *InfSourcePathToMigrateMediaType = 2;

Finish:
    //_SEH2_EXCEPT
    //_SEH2_END;

    if (Result)
    {
        *OutInfFile = InfFile;
        return Result;
    }

    if (InfFile)
    {
        if (IsSyncAccess)
        {
            if (BeginSynchronizedAccess(&InfFile->PrivateResource))
                DestroyPrivateResource(&InfFile->PrivateResource);
        }

        if (InfFile->StringTable)
            _pSpUtilsStringTableDestroy(InfFile->StringTable);

      #if 0
        if (InfFile->LogContext)
            DeleteLogContext((PVOID)InfFile->LogContext);
      #endif

        MyFree(InfFile);//pSetupFreeWithTag('fniL')
    }

    pSetupUnmapAndCloseFile(File, MapFile, FileBase);

    return Result;
}

DWORD WINAPI PreprocessInf(PWCHAR FileImage, DWORD* OutCharCount, BOOL IsFindClassGuidName, PWCHAR ClassGuidName, DWORD Locale,
                           PVOID LogContext, PCWSTR Filename, BOOL* OutIsWindows95Inf, PPREPROCESS_INF_DATA PreprocessData)
{
    PWCHAR NullGuid = L"{00000000-0000-0000-0000-000000000000}";
    PWCHAR FileImageEnd;
    PWCHAR Strings[5];
    PWCHAR StringsEnd[5];
    PWCHAR VersionEnd;
    PWCHAR EndPtr;
    PWCHAR pChar;
    DWORD LocaleFromStrings;
    DWORD StringsLine[5];
    DWORD StringsEndLine[5];
    DWORD StartLocale;
    //DWORD locale = 0;
    DWORD StrCounter = 1;
    DWORD Err = ERROR_SUCCESS;
    DWORD Idx = 0;
    DWORD ix;
    BOOL IsWindows95Inf = FALSE;
    BOOL IsVersion = FALSE;
    BOOL IsLocale = FALSE;
    WCHAR Char;

    pChar = FileImage;
    VersionEnd = FileImageEnd = &FileImage[*OutCharCount];

    ERR("PreprocessInf: %X-%X (%X), CharCount %X (%d)\n", FileImage, FileImageEnd, ((DWORD_PTR)FileImageEnd - (DWORD_PTR)FileImage), *OutCharCount, *OutCharCount);

    ZeroMemory(Strings, sizeof(Strings));
    ZeroMemory(StringsEnd, sizeof(StringsEnd));

    StartLocale = (Locale & 0x3FF);

    //_SEH2_TRY

    while (TRUE)
    {
        if (pChar >= FileImageEnd || *pChar == 0x1A)
            break;

        Char = *pChar;
        do
        {
            if (Char == '\n')
                StrCounter++;
            else if (!IsWhitespace(pChar))
                break;

            pChar++;

            if (pChar >= FileImageEnd)
                goto Finish;

            Char = *pChar;
        }
        while (Char != 0x1A);

        if (pChar >= FileImageEnd || Char == 0x1A)
            break;

        if (Char == '[')
        {
            if (Idx)
            {
                StringsEnd[Idx] = pChar;
                StringsEndLine[Idx] = StrCounter;
                Idx = 0;
            }

            pChar++;
            IsVersion = FALSE;

            if (pChar < (FileImageEnd - 7) && pChar[7] == ']')
            {
                if (!_wcsnicmp(pChar, L"Version", 7))
                {
                    IsVersion = 1;
                    pChar += 8;
                    VersionEnd = (FileImageEnd - 9);
                }
                else if (!Strings[4] && !_wcsnicmp(pChar, L"Strings", 7))
                {
                    Idx = 4;
                    Strings[Idx] = (pChar - 1);
                    StringsLine[Idx] = StrCounter;
                    pChar += 8;
                }
            }
            else if (Locale)
            {
                if (!Strings[1] &&
                    pChar < (FileImageEnd - 12) &&
                    pChar[12] == ']' &&
                    pChar[7] == '.' &&
                    !_wcsnicmp(pChar, L"Strings", 7))
                {
                    LocaleFromStrings = wcstoul((pChar + 8), &EndPtr, 16);

                    if (EndPtr == (pChar + 12))
                    {
                        IsLocale = TRUE;
                        //locale = Locale;

                        if (LocaleFromStrings == Locale)
                        {
                            Idx = 1;
                        }
                        else
                        {
                            //locale = StartLocale;

                            if (LocaleFromStrings == StartLocale)
                            {
                                if (!Strings[2])
                                    Idx = 2;
                            }
                            else if ((LocaleFromStrings & 0x3FF) == StartLocale && !Strings[3])
                            {
                                Idx = 3;

                                //if (!Strings[2])
                                //    locale = LocaleFromStrings;
                            }
                        }

                        if (Idx)
                        {
                            Strings[Idx] = (pChar - 1);
                            StringsLine[Idx] = StrCounter;
                        }

                        pChar += 13;
                        break;
                    }
                }
            }
        }
        else if (IsVersion && pChar < VersionEnd)
        {
            if (!IsWindows95Inf && !_wcsnicmp(pChar, L"Signature", 9))
            {
                pChar += 9;

                while (pChar <= FileImageEnd - 9)
                {
                    Char = *pChar;
                    if (Char == 0x1A || Char == '\n')
                        break;

                    pChar++;

                    if (Char == '$')
                    {
                        if (!_wcsnicmp(pChar, L"Chicago$", 8))
                        {
                            pChar += 8;
                            IsWindows95Inf = TRUE;
                        }
                        else if ((pChar + 11) <= FileImageEnd)
                        {
                            if (!_wcsnicmp(pChar, L"Windows NT$", 11) ||
                                !_wcsnicmp(pChar, L"Windows 95$", 11))
                            {
                                pChar += 11;
                                IsWindows95Inf = TRUE;
                            }
                        }

                        break;
                    }
                }
            }
            else
            {
                if (IsFindClassGuidName && !_wcsnicmp(pChar, L"ClassGUID", 9))
                {
                    pChar += 9;

                    if (!ClassGuidName)
                        ClassGuidName = NullGuid;

                    while (pChar <= (FileImageEnd - 38))
                    {
                        Char = *pChar;
                        if (Char == 0x1A || Char == '\n')
                            break;

                        pChar++;

                        if (Char == '{')
                        {
                            if (pChar[36] != '}' || _wcsnicmp(pChar, ClassGuidName + 1, '$'))
                            {
                                if (ClassGuidName == NullGuid)
                                    IsFindClassGuidName = FALSE;
                            }
                            else if (ClassGuidName != NullGuid)
                            {
                                IsFindClassGuidName = FALSE;
                            }

                            pChar += 37;
                            break;
                        }
                    }

                    if (IsFindClassGuidName)
                    {
                        ERR("PreprocessInf: ERROR_CLASS_MISMATCH\n");
                        Err = ERROR_CLASS_MISMATCH;
                        break;
                    }
                }
            }
        }

        while (TRUE)
        {
            if (pChar >= FileImageEnd || *pChar == 0x1A || *pChar == '\n')
                break;

            pChar++;
        }
    }

Finish:
    //_SEH2_EXCEPT
    //_SEH2_END;

    if (Err != ERROR_SUCCESS)
    {
        ERR("PreprocessInf: Err %X\n", Err);
        return Err;
    }

    ASSERT(pChar <= FileImageEnd);

    if (pChar < FileImageEnd)
        *OutCharCount = (pChar - FileImage);

    if (PreprocessData)
    {
        if (Idx)
        {
            StringsEnd[Idx] = pChar;
            StringsEndLine[Idx] = StrCounter;
        }

        ix = 1;
        do
        {
            if (Strings[ix])
                break;

            ix++;
        }
        while (ix < 5);

        if (LogContext && IsWindows95Inf)
        {
            if (ix >= 5)
            {
                // pSetupWriteLogEntry(LogContext, 64, 0xEFCC, 0, Locale, StartLocale, locale, Filename);
                ERR("PreprocessInf: No [STRINGS.%04X], [STRINGS.%04X] or [STRINGS] section in '%S'.\n", Locale, StartLocale, Filename);
            }

            if (IsLocale && ix > 2)
            {
                if (ix > 3)
                {
                    //pSetupWriteLogEntry(LogContext, 32, 0xEFCD, 0, Locale, StartLocale, locale, Filename);
                    ERR("PreprocessInf: No [STRINGS.%04X] or [STRINGS.%04X] section in '%S', using [STRINGS] instead.\n", Locale, StartLocale, Filename);
                }
                else
                {
                    ERR("PreprocessInf: FIXME 'locale'\n");
                    //pSetupWriteLogEntry(LogContext, 32, 0xEFCE, 0, Locale, StartLocale, locale, Filename);
                    //ERR("PreprocessInf: No [STRINGS.%04X] or [STRINGS.%04X] section in '%S', using [STRINGS.%04X] instead.\n", Locale, StartLocale, locale, Filename);
                }
            }
        }

        if (IsWindows95Inf && ix < 5)
        {
            PreprocessData->StringsSection = Strings[ix];
            PreprocessData->StringsSectionEnd = StringsEnd[ix];
            PreprocessData->StringsSectionLine = StringsLine[ix];
            PreprocessData->StringsSectionEndLine = StringsEndLine[ix];

            ERR("PreprocessInf: %X-%X, %d-%d\n", Strings[ix], StringsEnd[ix], StringsLine[ix], StringsEndLine[ix]);
        }
        else
        {
            ZeroMemory(PreprocessData, sizeof(*PreprocessData));
        }
    }

  #if 0
    ix = 1;
    do
    {
        ERR("PreprocessInf: [%d] %X-%X, %d-%d\n", ix, Strings[ix], StringsEnd[ix], StringsLine[ix], StringsEndLine[ix]);
        ix++;
    }
    while (ix < 5);
  #endif

    *OutIsWindows95Inf = IsWindows95Inf;

    return Err;
}

PINF_FILE WINAPI AllocateLoadedInfDescriptor(DWORD SectionCount, DWORD LineCount, DWORD ValueCount, PVOID LogContext)
{
    PINF_FILE Inf;

    ERR("AllocateLoadedInfDescriptor: %d, %d, %d\n", SectionCount, LineCount, ValueCount);

    Inf = MyMalloc(sizeof(*Inf));//MyDebugMalloc 'fniL'
    if (!Inf)
    {
        ERR("AllocateLoadedInfDescriptor: Inf is NULL\n");
        return NULL;
    }
    ZeroMemory(Inf, sizeof(*Inf));

    Inf->SectionBlock = MyMalloc(sizeof(INF_SECTION) * SectionCount);//MyDebugMalloc
    if (!Inf->SectionBlock)
    {
        ERR("AllocateLoadedInfDescriptor: SectionBlock is NULL\n");
        MyFree(Inf);//pSetupFreeWithTag, 'fniL'
        return NULL;
    }

    Inf->LineBlock = MyMalloc(sizeof(INF_LINE) * LineCount);//MyDebugMalloc
    if (!Inf->LineBlock)
    {
        ERR("AllocateLoadedInfDescriptor: LineBlock is NULL\n");
        MyFree(Inf->SectionBlock);//pSetupFree
        MyFree(Inf);//pSetupFreeWithTag, 'fniL'
        return NULL;
    }

    Inf->ValueBlock = MyMalloc(4 * ValueCount);//MyDebugMalloc
    if (!Inf->ValueBlock)
    {
        ERR("AllocateLoadedInfDescriptor: ValueBlock is NULL\n");
        MyFree(Inf->LineBlock);
        MyFree(Inf->SectionBlock);
        MyFree(Inf);//pSetupFreeWithTag, 'fniL'
        return NULL;
    }

    Inf->StringTable = _pSpUtilsStringTableInitialize(0);
    if (!Inf->StringTable)
    {
        ERR("AllocateLoadedInfDescriptor: StringTable is NULL\n");
        MyFree(Inf->ValueBlock);
        MyFree(Inf->LineBlock);
        MyFree(Inf->SectionBlock);
        MyFree(Inf);//pSetupFreeWithTag, 'fniL'
    }

    //Inf->LogContext = NULL;

#if 0
    if (InheritLogContext(LogContext, &Inf->LogContext))
    {
        ERR("AllocateLoadedInfDescriptor: Error!\n");
        _pSpUtilsStringTableDestroy(Inf->StringTable);
        MyFree(Inf->ValueBlock);
        MyFree(Inf->LineBlock);
        MyFree(Inf->SectionBlock);
        MyFree(Inf);//pSetupFreeWithTag, 'fniL'
        return NULL;
    }
#endif

    if (!InitPrivateResource(&Inf->PrivateResource))
    {
        ERR("AllocateLoadedInfDescriptor: InitPrivateResource() failed!\n");
        //DeleteLogContext(Inf->LogContext);
        _pSpUtilsStringTableDestroy(Inf->StringTable);
        MyFree(Inf->ValueBlock);
        MyFree(Inf->LineBlock);
        MyFree(Inf->SectionBlock);
        MyFree(Inf);//pSetupFreeWithTag, 'fniL'
        return NULL;
    }

    Inf->MapFile = INVALID_HANDLE_VALUE;
    Inf->File = INVALID_HANDLE_VALUE;
    Inf->Tag = '$fnI';

    return Inf;
}

VOID FreeInfOrPnfStructures(PINF_FILE Inf)
{
    if (Inf->File != INVALID_HANDLE_VALUE)
    {
        pSetupUnmapAndCloseFile(Inf->File, Inf->MapFile, Inf->FileViewBase);
        _pSpUtilsStringTableDestroy(Inf->StringTable);
        goto Finish;
    }

    MyFree(Inf->ValueBlock);//pSetupFree
    MyFree(Inf->LineBlock);
    MyFree(Inf->SectionBlock);

    _pSpUtilsStringTableDestroy(Inf->StringTable);

    if (Inf->VersionBlock.DataBlock)
        MyFree(Inf->VersionBlock.DataBlock);//pSetupFreeWithTag('dbvL')

    if (Inf->SubstListHead)
    {
        MyFree(Inf->SubstListHead);
        Inf->SubstListHead = NULL;
    }

    if (Inf->OsLoaderPath)
        MyFree(Inf->OsLoaderPath);

    if (Inf->SourcePath)
        MyFree(Inf->SourcePath);

    if (Inf->OriginalInfName)
        MyFree(Inf->OriginalInfName);

Finish:

    if (Inf->UserDirIdList.Head)
        MyFree(Inf->UserDirIdList.Head);

    //DeleteLogContext(Inf->LogContext);
    Inf->LogContext = NULL;

    Inf->Tag = 0;
}

VOID SkipWhitespace(PWCHAR* OutCurrentLine, PWCHAR End)
{
    WCHAR Char;

    while (*OutCurrentLine < End)
    {
        Char = **OutCurrentLine;

        if (Char == '\n')
            break;

        if (Char != 0 && !IsWhitespace(*OutCurrentLine))
            break;

        (*OutCurrentLine)++;
    }
}

BOOL MergeDuplicateSection(PINF_PARSE_DATA InfParse)
{
    PINF_SECTION InfSection;
    PINF_SECTION LastInfSection;
    PINF_LINE LineBuffer;
    PINF_LINE EndLines1;
    PINF_FILE InfFile;
    DWORD SizeBuffer;
    DWORD Count1;
    DWORD Count2;
    DWORD Size;

    InfFile = InfParse->Inf;

    if (InfFile->SectionCount < 2)
        return TRUE;

    InfSection = InfFile->SectionBlock;
    LastInfSection = &InfSection[InfFile->SectionCount - 1];

    while (InfSection < LastInfSection)
    {
        if (InfSection->Id == LastInfSection->Id)
            break;

        InfSection++;
    }

    if (InfSection == LastInfSection)
        return TRUE;

    Count1 = InfSection->LinesInSection;
    Count2 = LastInfSection->LinesInSection;

    EndLines1 = &InfFile->LineBlock[InfSection->OffsetToLineBlock + Count1];

    SizeBuffer = (Count2 * sizeof(INF_LINE));
    LineBuffer = MyMalloc(SizeBuffer);//MyDebugMalloc
    if (!LineBuffer)
    {
        ERR("MergeDuplicateSection: MyMalloc() failed\n");
        return FALSE;
    }

    CopyMemory(LineBuffer, &InfFile->LineBlock[LastInfSection->OffsetToLineBlock], SizeBuffer);

    Size = (InfParse->LineBlockCount - (InfSection->OffsetToLineBlock + Count1) - Count2) * sizeof(INF_LINE);
    MoveMemory((EndLines1 + Count2), EndLines1, Size);

    CopyMemory(&InfFile->LineBlock[Count1] + InfSection->OffsetToLineBlock, LineBuffer, SizeBuffer);

    MyFree(LineBuffer);//pSetupFree

    Count1 += Count2;

    while (TRUE)
    {
        InfSection++;
        if (InfSection >= LastInfSection)
            break;

        InfSection->OffsetToLineBlock += Count2;
    }

    InfFile->SectionCount--;

    return TRUE;
}

VOID SkipLine(PINF_PARSE_DATA Context, PWCHAR* OutCurrentLine)
{
    PWCHAR NextLine;

    if (*OutCurrentLine >= Context->SectionEnd)
        return;

    do
    {
        if (**OutCurrentLine == '\n')
            break;

        NextLine = (*OutCurrentLine + 1);
        *OutCurrentLine = NextLine;
    }
    while (NextLine < Context->SectionEnd);

    if (*OutCurrentLine < Context->SectionEnd)
    {
        Context->ErrorLineNumber++;
        (*OutCurrentLine)++;
    }
}

DWORD ParseSectionLine(PINF_PARSE_DATA Context, PWCHAR* OutLocation)
{
    PINF_SECTION NewSectionBlock;
    PWCHAR pChar;
    DWORD Err = ERROR_SUCCESS;
    DWORD SectionCount;
    DWORD ix;
    LONG Id;
    BOOL IsEndOfCycle = FALSE;
    WCHAR Char;

    ASSERT(**OutLocation == '[');

    pChar = Context->Buffer;

    for (ix = 0; !IsEndOfCycle; ix++)
    {
        (*OutLocation)++;

        if (*OutLocation == Context->SectionEnd)
        {
            ERR("ParseSectionLine: ERROR_BAD_SECTION_NAME_LINE\n");
            Err = ERROR_BAD_SECTION_NAME_LINE;
            IsEndOfCycle = TRUE;
            continue;
        }

        Char = **OutLocation;

        if (Char == '\n')
        {
            ERR("ParseSectionLine: ERROR_BAD_SECTION_NAME_LINE\n");
            Err = ERROR_BAD_SECTION_NAME_LINE;
            IsEndOfCycle = TRUE;
            continue;
        }

        if (Char == ']')
        {
            IsEndOfCycle = TRUE;
            *pChar = 0;
            continue;
        }

        if (ix >= 255)
        {
            ERR("ParseSectionLine: ERROR_SECTION_NAME_TOO_LONG\n");
            Err = ERROR_SECTION_NAME_TOO_LONG;
            IsEndOfCycle = TRUE;
            continue;
        }

        if (Char == 0)
            Char = ' ';

        *pChar = Char;

        pChar++;
    }

    if (Err != ERROR_SUCCESS)
    {
        return Err;
    }

    SkipLine(Context, OutLocation);

    SectionCount = Context->Inf->SectionCount;
    if (SectionCount == Context->SectionCount)
    {
        NewSectionBlock = MyRealloc(Context->Inf->SectionBlock, ((SectionCount + 10) * sizeof(INF_SECTION)));//pSetupRealloc
        if (!NewSectionBlock)
        {
            ERR("ParseSectionLine: ERROR_NOT_ENOUGH_MEMORY\n");
            return ERROR_NOT_ENOUGH_MEMORY;
        }

        Context->Inf->SectionBlock = NewSectionBlock;
        Context->SectionCount += 10;
    }

    Context->Inf->SectionBlock[SectionCount].LinesInSection = 0;
    Context->Inf->SectionBlock[SectionCount].OffsetToLineBlock = Context->LineBlockCount;

    Id = _pSpUtilsStringTableAddString(Context->Inf->StringTable, Context->Buffer, 2, NULL, 0);
    if (Id == -1)
    {
        ERR("ParseSectionLine: ERROR_NOT_ENOUGH_MEMORY\n");
        return ERROR_NOT_ENOUGH_MEMORY;
    }

    Context->Inf->SectionBlock[SectionCount].Id = Id;
    Context->Inf->SectionCount++;

    Context->IsSection = TRUE;

    return Err;
}

PWCHAR WINAPI pSetupVolatileDirIdToPath(PWCHAR DirectoryId, DWORD DirId, PWCHAR AppendPath, PINF_FILE InfFile)
{
    WCHAR PathBuffer[260];
    PWSTR NewPath;
    PWSTR Path;
    PWCHAR EndPtr;
    DWORD Length;
    DWORD Csidl;
    DWORD ix;

    ERR("pSetupVolatileDirIdToPath: '%S', %X, '%S', %X\n", DirectoryId, DirId, AppendPath, InfFile);

    if (DirectoryId)
    {
        Csidl = wcstoul(DirectoryId, &EndPtr, 10);
        if (EndPtr[0] != 0)
        {
            ERR("pSetupVolatileDirIdToPath: ERROR_INVALID_DATA\n");
            SetLastError(ERROR_INVALID_DATA);
            return NULL;
        }

        if (EndPtr == DirectoryId)
        {
            ERR("pSetupVolatileDirIdToPath: ERROR_INVALID_DATA\n");
            SetLastError(ERROR_INVALID_DATA);
            return NULL;
        }
    }
    else
    {
        Csidl = DirId;
    }

    if (!AppendPath)
        AppendPath = L"";

    Path = NULL;

    if (Csidl >= 0x8000 || !(Csidl & 0x4000))
    {
        for (ix = 0; ix < InfFile->UserDirIdList.Count; ix++)
        {
            if (InfFile->UserDirIdList.Head[ix].DirId == Csidl)
            {
                Path = InfFile->UserDirIdList.Head[ix].DirectoryId;
                break;
            }
        }
    }
    else if (SHGetSpecialFolderPathW(NULL, PathBuffer, (Csidl ^ 0x4000), TRUE))
    {
        Path = PathBuffer;
    }

    if (Path)
    {
        pSetupConcatenatePaths(Path, AppendPath, 0, &Length);

        NewPath = MyMalloc(Length * sizeof(WCHAR));//MyDebugMalloc
        if (!NewPath)
        {
            ERR("pSetupVolatileDirIdToPath: ERROR_NOT_ENOUGH_MEMORY\n");
            SetLastError(ERROR_NOT_ENOUGH_MEMORY);
            return NULL;
        }

        lstrcpyW(NewPath, Path);
        pSetupConcatenatePaths(NewPath, AppendPath, Length, NULL);
    }
    else
    {
        NewPath = pSetupDuplicateString(AppendPath);//TrackedDuplicateString
        if (!NewPath)
        {
            ERR("pSetupVolatileDirIdToPath: NewPath is NULL\n");
            return NULL;
        }
    }

    Length = lstrlenW(NewPath);
    if (!Length)
    {
        ERR("pSetupVolatileDirIdToPath: Length is 0\n");
        return NewPath;
    }

    if (*CharPrevW(NewPath, &NewPath[Length]) == '\\' &&
        (Length != 3 || NewPath[1] != ':'))
    {
        NewPath[Length - 1] = 0;
    }

    return NewPath;
}

BOOL WINAPI InfLocateLine(PINF_FILE InfFile, PINF_SECTION InfSection, PCWSTR Key, DWORD* OutLineNumber, PINF_LINE* OutInfLine)
{
    LONG Id;
    DWORD LineNumber;
    PINF_LINE InfLine;
    DWORD NumChars;
    WCHAR Buffer[511];

    ERR("InfLocateLine: Key '%S'\n", Key);

    if (!Key)
    {
        if (*OutLineNumber >= InfSection->LinesInSection)
        {
            ERR("InfLocateLine: ret FALSE ('%S', %X, %X)\n", Key, *OutLineNumber, InfSection->LinesInSection);
            return FALSE;
        }

        *OutInfLine = &InfFile->LineBlock[*OutLineNumber + InfSection->OffsetToLineBlock];

        return TRUE;
    }

    lstrcpynW(Buffer, Key, 511);

    Id = _pSpUtilsStringTableLookUpString(InfFile->StringTable, Buffer, &NumChars, NULL, NULL, 2, NULL, 0);
    if (Id == -1)
    {
        ERR("InfLocateLine: ret FALSE ('%S')\n", Key);
        return FALSE;
    }

    LineNumber = *OutLineNumber;

    InfLine = &InfFile->LineBlock[InfSection->OffsetToLineBlock + LineNumber];

    while (LineNumber < InfSection->LinesInSection)
    {
        if (InfLine->Flags & 2)
        {
            if (InfFile->ValueBlock[InfLine->OffsetToValueBlock] == Id)
            {
                *OutInfLine = InfLine;
                *OutLineNumber = LineNumber;
                return TRUE;
            }
        }

        LineNumber++;
        InfLine++;
    }

    ERR("InfLocateLine: ret FALSE\n");
    return FALSE;
}

PWCHAR WINAPI InfGetField(PINF_FILE InfFile, PINF_LINE InfLine, DWORD FieldNumber, DWORD* OutFieldId)
{
    DWORD Id;
    DWORD FieldOffset;

    if (InfLine->Flags & 1)
    {
        FieldOffset = (FieldNumber + 1);
        if (!FieldOffset)
        {
            ERR("InfGetField: ret NULL\n");
            return NULL;
        }
    }
    else if (InfLine->Flags & 2)
    {
        if (FieldNumber > 1)
        {
            TRACE("InfGetField: ret NULL\n");
            return NULL;
        }

        FieldOffset = 1;
    }
    else
    {
        if (!FieldNumber)
        {
            ERR("InfGetField: ret NULL\n");
            return NULL;
        }

        FieldOffset = (FieldNumber - 1);
    }

    if (FieldOffset >= InfLine->NumberOfValues)
    {
        TRACE("InfGetField: ret NULL\n");
        return NULL;
    }

    Id = InfFile->ValueBlock[FieldOffset + InfLine->OffsetToValueBlock];

    if (OutFieldId)
        *OutFieldId = Id;

    return _pSpUtilsStringTableStringFromId(InfFile->StringTable, Id);
}

PWCHAR LocateStringSubstitute(PINF_PARSE_DATA Context, PWCHAR DirectoryId)
{
    PINF_LINE InfLine;
    DWORD LineNumber = 0;

    ASSERT(Context->Inf->SectionCount > 1);
    ASSERT(Context->Inf->HasStrings);

    if (!InfLocateLine(Context->Inf, Context->Inf->SectionBlock, DirectoryId, &LineNumber, &InfLine))
    {
        TRACE("LocateStringSubstitute: ret NULL\n");
        return NULL;
    }

    return InfGetField(Context->Inf, InfLine, 1, NULL);
}

PWCHAR WINAPI pSetupDirectoryIdToPathEx(PWCHAR DirectoryId, DWORD* OutDirId, PWCHAR AppendPath, PWCHAR InfPath, PWCHAR* OutOsLoaderPath, BOOL* OutIsShellSpecialFolder)
{
    //PWCHAR OsLoaderPath;
    PWCHAR PathEx;
    PWCHAR EndPtr;
    PCWSTR Path;
    DWORD PathLength;
    DWORD Result;
    DWORD DirId;
    //DWORD Err;
    WCHAR PathBuffer[260];

    ERR("pSetupDirectoryIdToPathEx: '%S', '%S', '%S'\n", DirectoryId, AppendPath, InfPath);

    if (OutIsShellSpecialFolder)
        *OutIsShellSpecialFolder = 0;

    if (DirectoryId)
    {
        DirId = wcstoul(DirectoryId, &EndPtr, 10);

        if (*EndPtr || EndPtr == DirectoryId)
        {
            SetLastError(ERROR_INVALID_DATA);
            return NULL;
        }

        if (OutDirId) // DirectoryIdInt
            *OutDirId = DirId;
    }
    else
    {
        ASSERT(OutDirId);
        DirId = *OutDirId;
    }

    if (!AppendPath)
        AppendPath = L"";

    if (DirId == 0) // DIRID_NULL
    {
        Path = NULL;
    }
    else if (DirId == 1) // DIRID_SRCPATH
    {
        ERR("%s: FIXME\n", __FUNCTION__);
        ASSERT(0);
      #if 0
        if (!InfPath)
            Path = SystemSourcePath;
        else
            Path = InfPath;
      #endif
    }
    else if (DirId == 10 || DirId == 25) // DIRID_WINDOWS // DIRID_SHARED
    {
        Path = OsDirectory; // WindowsDirectory
    }
    else if (DirId == 11) // DIRID_SYSTEM
    {
        Path = SystemDirectory;
    }
    else if (DirId == 12) // DIRID_DRIVERS
    {
        Path = DriversDirectory;
    }
    else if (DirId == 17) // DIRID_INF
    {
        Path = InfDirectory;
    }
    else if (DirId == 18) // DIRID_HELP
    {
        lstrcpynW(PathBuffer, OsDirectory, 260);//WindowsDirectory
        pSetupConcatenatePaths(PathBuffer, L"help", 260, 0);
        Path = PathBuffer;
    }
    else if (DirId == 20) // DIRID_FONTS
    {
        lstrcpynW(PathBuffer, OsDirectory, 260);//WindowsDirectory
        pSetupConcatenatePaths(PathBuffer, L"fonts", 260, 0);
        Path = PathBuffer;
    }
    else if (DirId == 21) // DIRID_VIEWERS
    {
        lstrcpynW(PathBuffer, SystemDirectory, 260);
        pSetupConcatenatePaths(PathBuffer, L"viewers", 260, 0);
        Path = PathBuffer;
    }
    else if (DirId == 23) // DIRID_COLOR
    {
        lstrcpynW(PathBuffer, SystemDirectory, 260);

        if (OsVersionInfo.dwPlatformId == 2)//OSVersionInfo
        {
            pSetupConcatenatePaths(PathBuffer, L"spool\\drivers\\color", 260, NULL);
        }
        else
        {
            pSetupConcatenatePaths(PathBuffer, L"color", 260, NULL);
        }

        Path = PathBuffer;
    }
    else if (DirId == 24) // DIRID_APPS
    {
        lstrcpynW(PathBuffer, OsDirectory, 260);//WindowsDirectory
        PathBuffer[2] = 0;
        Path = PathBuffer;
    }
    else if (DirId == 30 || DirId == 54) // DIRID_BOOT // DIRID_LOADER
    {
        if (OutOsLoaderPath && *OutOsLoaderPath)
        {
            lstrcpynW(PathBuffer, *OutOsLoaderPath, 260);
        }
        else
        {
            ERR("%s: FIXME\n", __FUNCTION__);
            ASSERT(0);
          #if 0
            Err = pSetupGetOsLoaderDriveAndPath(0, PathBuffer, 260, &PathLength);
            if (Err != ERROR_SUCCESS)
            {
                SetLastError(Err);
                return NULL;
            }

            if (OutOsLoaderPath)
            {
                PathLength *= 2;
                OsLoaderPath = MyMalloc(PathLength);//MyDebugMalloc

                *OutOsLoaderPath = OsLoaderPath;
                if (!OsLoaderPath)
                {
                    SetLastError(ERROR_NOT_ENOUGH_MEMORY);
                    return NULL;
                }

                CopyMemory(OsLoaderPath, PathBuffer, PathLength);
            }
          #endif
        }

        if (DirId == 30) // DIRID_BOOT
        {
            ERR("%s: FIXME\n", __FUNCTION__);
            ASSERT(0);
          #if 0
            if (PathBuffer[0] && PathBuffer[1] == ':' && PathBuffer[2] == '\\')
                PathBuffer[3] = 0;
            else
                lstrcpynW(PathBuffer, OsSystemPartitionRoot, 260);
          #endif
        }

        Path = PathBuffer;
    }
    else if (DirId == 50) // DIRID_SYSTEM16
    {
        ERR("%s: FIXME\n", __FUNCTION__);
        ASSERT(0);
      #if 0
        Path = System16Directory;
      #endif
    }
    else if (DirId == 51) // DIRID_SPOOL
    {
        lstrcpynW(PathBuffer, SystemDirectory, 260);
        pSetupConcatenatePaths(PathBuffer, L"spool", 260, 0);
        Path = PathBuffer;
    }
    else if (DirId == 52) // DIRID_SPOOLDRIVERS
    {
        Result = GetPrinterDriverDirectoryW(0, 0, 1, (LPBYTE)PathBuffer, 520, &PathLength);
        if (!Result)
        {
            return NULL;
        }

        Path = PathBuffer;
    }
    else if (DirId == 53) // DIRID_USERPROFILE
    {
        Result = GetEnvironmentVariableW(L"USERPROFILE", PathBuffer, 260);
        if (!Result)
        {
            return NULL;
        }

        Path = PathBuffer;
    }
    else if (DirId == 55) // DIRID_PRINTPROCESSOR
    {
        Result = GetPrintProcessorDirectoryW(0, 0, 1, (LPBYTE)PathBuffer, 520, &PathLength);
        if (!Result)
        {
            return NULL;
        }

        Path = PathBuffer;
    }
    else if (DirId == 0xFFFF || DirId == 0xFFFFFFFF) // DIRID_ABSOLUTE_16BIT // DIRID_ABSOLUTE
    {
        Path = NULL;
    }
    else
    {
        if (DirId >= 0x8000) // DIRID_USER
        {
            SetLastError(ERROR_SUCCESS);
            return NULL;
        }

        if (DirId & 0x4000) // IsSystem_0x4xxx Shell Special Folder
        {
            if (OutIsShellSpecialFolder)
                *OutIsShellSpecialFolder = 1;

            SetLastError(ERROR_SUCCESS);
            return NULL;
        }

        lstrcpynW(PathBuffer, SystemDirectory, 260);
        pSetupConcatenatePaths(PathBuffer,  L"unknown", 260, 0);
        Path = PathBuffer;
    }

    if (Path)
    {
        pSetupConcatenatePaths((LPWSTR)Path, AppendPath, 0, &PathLength);

        PathEx = MyMalloc(PathLength * sizeof(WCHAR));//MyDebugMalloc
        if (!PathEx)
        {
            SetLastError(ERROR_NOT_ENOUGH_MEMORY);
            return NULL;
        }

        lstrcpyW(PathEx, Path);
        pSetupConcatenatePaths(PathEx, AppendPath, PathLength, 0);
    }
    else
    {
        PathEx = pSetupDuplicateString(AppendPath);//TrackedDuplicateString
    }

    if (PathEx)
    {
        PathLength = lstrlenW(PathEx);
        if (PathLength)
        {
            if (*CharPrevW(PathEx, &PathEx[PathLength]) == '\\' && (PathLength != 3 || PathEx[1] != ':'))
                PathEx[PathLength - 1] = 0;
        }
    }

    ERR("pSetupDirectoryIdToPathEx: ret '%S' ('%S', '%S', '%S')\n", PathEx, DirectoryId, AppendPath, InfPath);
    return PathEx;
}

VOID WINAPI ProcessForSubstitutions(PINF_PARSE_DATA Context, PCWSTR ParseBuffer, DWORD* OutTypeSubst)
{
    PWCHAR pDest;
    PCWSTR pSrc;
    PWCHAR SubstEnd;
    DWORD SubstLen;
    PWCHAR string;
    DWORD Len;
    DWORD ix;
    DWORD DirId;
    PWCHAR DestEnd;
    WCHAR DirectoryId[511]={0};
    WCHAR PathBuffer[260];
    BOOL IsShellSpecialFolder;

    ERR("ProcessForSubstitutions: '%S'\n", ParseBuffer);

    *OutTypeSubst = 0;

    pSrc = ParseBuffer;
    pDest = Context->Buffer;
    DestEnd = &Context->Buffer[0x1001];

    while (*pSrc)
    {
        if (*pSrc != '%')
        {
            if (pDest < DestEnd)
            {
                *pDest = *pSrc;
                pDest++;
            }

            pSrc++;
            continue;
        }

        pSrc++;

        if (*pSrc == '%')
        {
            if (pDest < DestEnd)
            {
                *pDest = '%';
                pDest++;
            }

            pSrc++;
            continue;
        }

        SubstEnd = wcschr(pSrc, '%');
        if (!SubstEnd)
        {
            if (pDest < DestEnd)
            {
                *pDest = '%';
                pDest++;
            }

            continue;
        }

        IsShellSpecialFolder = FALSE;

        SubstLen = (SubstEnd - pSrc);

        if (SubstLen > 510)
        {
            string = NULL;
        }
        else
        {
            lstrcpynW(DirectoryId, pSrc, (SubstLen + 1));

            if (Context->IsVolatileDirIds)
            {
                ERR("ProcessForSubstitutions: '%S'\n", DirectoryId);

                string = pSetupVolatileDirIdToPath(DirectoryId, 0, NULL, Context->Inf);
                if (string)
                {
                    lstrcpynW(PathBuffer, string, 260);
                    MyFree(string);//pSetupFree
                    string = PathBuffer;

                    if (SubstEnd[1] == '\\')
                    {
                        Len = lstrlenW(PathBuffer);
                        if (Len)
                        {
                            if (*CharPrevW(PathBuffer, &PathBuffer[Len]) == '\\')
                                PathBuffer[Len - 1] = 0;
                        }
                    }
                }
            }
            else
            {
                if (Context->Inf->HasStrings)
                {
                    string = LocateStringSubstitute(Context, DirectoryId);
                    ERR("ProcessForSubstitutions: '%S' '%S'\n", DirectoryId, string);
                }
                else
                {
                    string = NULL;
                    ERR("ProcessForSubstitutions: '%S'\n", DirectoryId);
                }

                if (!string)
                {
                    string = pSetupDirectoryIdToPathEx(DirectoryId,
                                                       &DirId,
                                                       NULL,
                                                       Context->InfPath,
                                                       &Context->OsLoaderPath,
                                                       &IsShellSpecialFolder);
                    if (string)
                    {
                        lstrcpynW(PathBuffer, string, 260);
                        MyFree(string);
                        string = PathBuffer;

                        if (SubstEnd[1] == '\\')
                        {
                            Len = lstrlenW(PathBuffer);
                            if (Len)
                            {
                                if (*CharPrevW(PathBuffer, &PathBuffer[Len]) == '\\')
                                    PathBuffer[Len - 1] = 0;
                            }
                        }

                        if (DirId == 30 || DirId == 54) // DIRID_BOOT // DIRID_LOADER
                            Context->Inf->OsLoaderPath = Context->OsLoaderPath;
                    }
                }
            }
        }

        if (!string)
        {
            if (pDest < DestEnd)
            {
                *pDest = '%';
                pDest++;
            }

            for (ix = 0; ix <= SubstLen; ix++, pSrc++)
            {
                if (pDest < DestEnd)
                    *pDest++ = *pSrc;
            }

            if (SubstLen <= 510)
                *OutTypeSubst = (IsShellSpecialFolder ? 2 : 1);

            continue;
        }

        SubstLen = lstrlen(string);

        for (ix = 0; ix < SubstLen; ix++)
        {
            if (pDest < DestEnd)
                *pDest++ = string[ix];
        }

        pSrc = (SubstEnd + 1);
    }

    *pDest = 0;
    ERR("ProcessForSubstitutions: exit '%S'\n", Context->Buffer);
}

BOOL WINAPI AddUnresolvedSubstToList(PINF_FILE InfFile, DWORD OffsetToValue, BOOL IsNotIgnoreCase)
{
    PSTRINGSUBST_NODE HeadNodes;
    PSTRINGSUBST_NODE NewHead;

    ERR("AddUnresolvedSubstToList: %X, %X, %X\n", InfFile, OffsetToValue, IsNotIgnoreCase);

    HeadNodes = InfFile->SubstListHead;
    if (HeadNodes)
    {
        NewHead = MyRealloc(HeadNodes, ((InfFile->SubstValueCount + 1) * sizeof(*NewHead)));//pSetupRealloc
        if (!NewHead)
        {
            ERR("AddUnresolvedSubstToList: ret FALSE\n");
            return FALSE;
        }
    }
    else
    {
        ASSERT(!(InfFile->SubstValueCount));

        NewHead = MyMalloc(sizeof(*NewHead));//MyDebugMalloc
        if (!NewHead)
        {
            ERR("AddUnresolvedSubstToList: ret FALSE\n");
            return FALSE;
        }
    }

    if (InfFile->SubstValueCount)
    {
        if (OffsetToValue == NewHead[InfFile->SubstValueCount - 1].OffsetToValue)
            NewHead[InfFile->SubstValueCount - 1].OffsetToValue++;
    }

    NewHead[InfFile->SubstValueCount].OffsetToValue = OffsetToValue;
    NewHead[InfFile->SubstValueCount].Id = InfFile->ValueBlock[OffsetToValue];
    NewHead[InfFile->SubstValueCount].IsNotIgnoreCase = IsNotIgnoreCase;

    InfFile->SubstValueCount++;
    InfFile->SubstListHead = NewHead;

    return TRUE;
}

VOID WINAPI ParseValueString(PINF_PARSE_DATA Context, PWCHAR* OutLocation, BOOL IsKey, DWORD* OutTypeSubst)
{
    PWSTR MultiLlinePtr = NULL;
    PWSTR FrontOfBuffer;
    PWSTR Location;
    WCHAR Buffer[512];
    PWCHAR pChar;
    WCHAR Char;
    DWORD ix = 0;
    BOOL IsStartQuotes = FALSE;

    TRACE("ParseValueString: %X, '%S'\n", *OutLocation, *OutLocation);

    pChar = Buffer;
    FrontOfBuffer = (pChar - 1);

    for (Location = *OutLocation; Location < Context->SectionEnd; )
    {
        Char = *Location;

        if (Char == '\n')
        {
NewLine:
            if (!MultiLlinePtr || MultiLlinePtr <= FrontOfBuffer)
                break;

            pChar = (FrontOfBuffer + 1);

            SkipLine(Context, &Location);
            SkipWhitespace(&Location, Context->SectionEnd);

            MultiLlinePtr = NULL;

            continue;
        }

        if (Char == '\r')
        {
            Location++;
            continue;
        }

        if (Char == '\"')
        {
            Location++;

            if (!IsStartQuotes)
            {
                IsStartQuotes = TRUE;
                continue;
            }

            if (Location >= Context->SectionEnd || *Location != '\"')
            {
                IsStartQuotes = FALSE;
                continue;
            }
        }
        else if (Char == ',')
        {
            if (!IsStartQuotes)
                break;
        }
        else if (Char == ';')
        {
            if (!IsStartQuotes)
                goto NewLine;
        }
        else if (Char == '=')
        {
            if (!IsStartQuotes && IsKey)
                break;
        }
        else if (Char == '\\')
        {
            if (!IsStartQuotes)
                MultiLlinePtr = pChar;
        }

        if (ix < 511)
        {
            if (*Location)
                *pChar = *Location;
            else
                *pChar = ' ';

            if (IsStartQuotes ||
                (*pChar != '\\' && !IsWhitespace(pChar)))
            {
                FrontOfBuffer = pChar;
            }

            pChar++;
            ix++;
        }

        Location++;
    }

    FrontOfBuffer[1] = 0;
    ERR("ParseValueString: '%S'\n", Buffer);

    *OutLocation = Location;

    if (Context->Inf->SectionCount > 1 || !Context->Inf->HasStrings)
    {
        ProcessForSubstitutions(Context, Buffer, OutTypeSubst);
    }
    else
    {
        lstrcpy(Context->Buffer, Buffer);
        *OutTypeSubst = 0;
    }
}

DWORD ParseValuesLine(PINF_PARSE_DATA Context, PWCHAR* OutLocation)
{
    PINF_LINE NewLineBlock;
    PINF_LINE LineBlock;
    PDWORD NewValueBlock;
    PWCHAR SectionEnd;
    DWORD TypeSubst;
    LONG Id;
    BOOL IsNotIgnoreCase;
    BOOL IsEndOfCycle;
    BOOL IsFirstValue = FALSE;
    BOOL IsHaveKey;

    TRACE("ParseValuesLine: %X, '%S'\n", *OutLocation, *OutLocation);

    SectionEnd = Context->SectionEnd;

    ParseValueString(Context, OutLocation, 1, &TypeSubst);

    if (*OutLocation < SectionEnd && **OutLocation == '=')
        IsHaveKey = TRUE;
    else
        IsHaveKey = FALSE;

    ASSERT(Context->Inf->SectionCount);
    Context->Inf->SectionBlock[Context->Inf->SectionCount - 1].LinesInSection++;

    if (Context->LineBlockCount == Context->LineCount)
    {
        NewLineBlock = MyRealloc(Context->Inf->LineBlock, ((Context->LineCount + 100) * sizeof(*NewLineBlock)));//pSetupRealloc
        if (!NewLineBlock)
        {
            ERR("ParseValuesLine: ERROR_NOT_ENOUGH_MEMORY\n");
            return ERROR_NOT_ENOUGH_MEMORY;
        }

        Context->Inf->LineBlock = NewLineBlock;
        Context->LineCount += 100;
    }

    Context->Inf->LineBlock[Context->LineBlockCount].OffsetToValueBlock = Context->ValueBlockCount;
    Context->Inf->LineBlock[Context->LineBlockCount].Flags = (IsHaveKey ? 3 : 0);

    LineBlock = &Context->Inf->LineBlock[Context->LineBlockCount];
    LineBlock->NumberOfValues = 0;

    IsEndOfCycle = FALSE;

    while (TRUE)
    {
        if (LineBlock->NumberOfValues == 1 && IsHaveKey)
            IsNotIgnoreCase = FALSE;
        else
            IsNotIgnoreCase = TRUE;

        Id = _pSpUtilsStringTableAddString(Context->Inf->StringTable, Context->Buffer, ((IsNotIgnoreCase ? 1 : 0) | 2), 0, 0);
        if (Id == -1)
        {
            ERR("ParseValuesLine: ERROR_NOT_ENOUGH_MEMORY\n");
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        ERR("ParseValuesLine: %X\n", Id);

        if (Context->ValueBlockCount == Context->ValueCount)
        {
            NewValueBlock = MyRealloc(Context->Inf->ValueBlock, ((Context->ValueCount + 500) * sizeof(*NewValueBlock)));
            if (!NewValueBlock)
            {
                ERR("ParseValuesLine: ERROR_NOT_ENOUGH_MEMORY\n");
                return ERROR_NOT_ENOUGH_MEMORY;
            }

            Context->Inf->ValueBlock = NewValueBlock;
            Context->ValueCount += 500;
        }

        if (LineBlock->NumberOfValues == 1 && IsHaveKey)
        {
            Context->Inf->ValueBlock[Context->ValueBlockCount] = Context->Inf->ValueBlock[Context->ValueBlockCount - 1];
            Context->Inf->ValueBlock[Context->ValueBlockCount - 1] = Id;

            if (TypeSubst != 0)
            {
                if (!AddUnresolvedSubstToList(Context->Inf, (Context->ValueBlockCount - 1), IsNotIgnoreCase))
                {
                    ERR("ParseValuesLine: ERROR_NOT_ENOUGH_MEMORY\n");
                    return ERROR_NOT_ENOUGH_MEMORY;
                }

                if (TypeSubst == 2)
                    Context->Inf->Flags |= 1;
            }

            IsFirstValue = FALSE;
        }
        else
        {
            Context->Inf->ValueBlock[Context->ValueBlockCount] = Id;

            if (TypeSubst != 0)
            {
                if (!AddUnresolvedSubstToList(Context->Inf, Context->ValueBlockCount, IsNotIgnoreCase))
                {
                    ERR("ParseValuesLine: ERROR_NOT_ENOUGH_MEMORY\n");
                    return ERROR_NOT_ENOUGH_MEMORY;
                }

                if (TypeSubst == 2)
                    Context->Inf->Flags |= 1;
            }
        }

        Context->ValueBlockCount++;
        LineBlock->NumberOfValues++;

        if (!IsHaveKey || LineBlock->NumberOfValues >= 2)
        {
            if (*OutLocation == SectionEnd || **OutLocation == '\n' || **OutLocation == ';')
            {
                IsEndOfCycle = TRUE;

                if (LineBlock->NumberOfValues == 1)
                {
                    ASSERT(!IsHaveKey);
                    IsHaveKey = TRUE;
                    Context->Inf->LineBlock[Context->LineBlockCount].Flags = 2;
                    IsFirstValue = TRUE;
                }
            }

            if (!IsFirstValue)
            {
                if (IsEndOfCycle)
                    break;

                (*OutLocation)++;

                SkipWhitespace(OutLocation, SectionEnd);
                ParseValueString(Context, OutLocation, 0, &TypeSubst);
            }
        }
    }

    Context->LineBlockCount++;
    SkipLine(Context, OutLocation);

    return ERROR_SUCCESS;
}

DWORD WINAPI ParseGenericLine(PINF_PARSE_DATA Context, PWCHAR* OutCurrentLine, BOOL* OutParseResult)
{
    WCHAR Char;

    TRACE("ParseGenericLine: %X, %X, '%S'\n", Context, *OutCurrentLine, *OutCurrentLine);

    *OutParseResult = FALSE;

    SkipWhitespace(OutCurrentLine, Context->SectionEnd);

    if (*OutCurrentLine == Context->SectionEnd)
    {
        *OutParseResult = TRUE;

        if (!MergeDuplicateSection(Context))
        {
            ERR("ParseGenericLine: ERROR_NOT_ENOUGH_MEMORY\n");
            return ERROR_NOT_ENOUGH_MEMORY;
        }

        TRACE("ParseGenericLine: SectionEnd\n");
        return ERROR_SUCCESS;
    }

    Char = **OutCurrentLine;

    if (Char == '\n' || Char == ';')
    {
        SkipLine(Context, OutCurrentLine);
        return ERROR_SUCCESS;
    }

    if (Char == '[')
    {
        if (!MergeDuplicateSection(Context))
        {
            ERR("ParseGenericLine: ERROR_NOT_ENOUGH_MEMORY\n");
            return ERROR_NOT_ENOUGH_MEMORY;
        }

        return ParseSectionLine(Context, OutCurrentLine);
    }

    if (!Context->IsSection)
    {
        ERR("ParseGenericLine: ERROR_EXPECTED_SECTION_NAME\n");
        return ERROR_EXPECTED_SECTION_NAME;
    }

    return ParseValuesLine(Context, OutCurrentLine);
}

PINF_SECTION WINAPI InfLocateSection(PINF_FILE InfFile, PCWSTR SectionName, DWORD* OutSectionNumber)
{
    PINF_SECTION Section;
    DWORD SectionNumber;
    DWORD SectionCount;
    DWORD NumChars;
    LONG Id;
    WCHAR Buffer[255];

    lstrcpynW(Buffer, SectionName, 255);

    Id = _pSpUtilsStringTableLookUpString(InfFile->StringTable, Buffer, &NumChars, NULL, NULL, 2, NULL, 0);
    if (Id == -1)
    {
        ERR("InfLocateSection: return NULL\n");
        return NULL;
    }

    Section = InfFile->SectionBlock;
    SectionCount = InfFile->SectionCount;
    SectionNumber = 0;

    if (!SectionCount)
    {
        ERR("InfLocateSection: return NULL\n");
        return NULL;
    }

    while (Section->Id != Id)
    {
        SectionNumber++;
        Section++;

        if (SectionNumber >= SectionCount)
        {
            ERR("InfLocateSection: return NULL\n");
            return NULL;
        }
    }

    if (OutSectionNumber)
        *OutSectionNumber = SectionNumber;

    return Section;
}

DWORD WINAPI ParseNewInf(PWCHAR FileImage, DWORD CharCount, PWCHAR InfPath, PWCHAR OsLoaderPath, PVOID LogContext, PINF_FILE* OutInf, PUINT OutErrorLine, PPREPROCESS_INF_DATA PreprocessData)
{
    PINF_SECTION InfSection;
    PINF_PARSE_DATA Context;
    PINF_LINE InfLine;
    PWCHAR SectionData[3][2];
    PWCHAR FileImageEnd;
    PWCHAR FieldString;
    PWCHAR CurrentLine;
    PWCHAR EndPtr;
    UINT Line[3];
    DWORD PathLength;
    DWORD MaxIdx;
    DWORD DirId;
    DWORD Err;
    DWORD ix;
    BOOL ParseResult;

    TRACE("ParseNewInf: '%S', %X (%d), '%S' (%X)\n", FileImage, CharCount, CharCount, InfPath, PreprocessData->StringsSection);

    *OutErrorLine = 0;

    Context = MyMalloc(sizeof(INF_PARSE_DATA));//MyDebugMalloc
    if (!Context)
    {
        ERR("ParseNewInf: ERROR_NOT_ENOUGH_MEMORY\n");
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    ZeroMemory(Context, sizeof(INF_PARSE_DATA));

    Context->Inf = AllocateLoadedInfDescriptor(50, 350, 1000, LogContext);
    if (!Context->Inf)
    {
        ERR("ParseNewInf: ERROR_NOT_ENOUGH_MEMORY\n");
        MyFree(Context);//pSetupFree
        return ERROR_NOT_ENOUGH_MEMORY;
    }

    Context->SectionCount = 50;
    Context->LineCount = 350;
    Context->ValueCount = 1000;

    Context->Inf->HasStrings = (PreprocessData->StringsSection != 0);
    Context->InfPath = InfPath;

    if (OsLoaderPath)
    {
        Context->OsLoaderPath = pSetupDuplicateString(OsLoaderPath);//TrackedDuplicateString
        if (!Context->OsLoaderPath)
        {
            ERR("ParseNewInf: ERROR_NOT_ENOUGH_MEMORY\n");
            FreeInfOrPnfStructures(Context->Inf);
            MyFree(Context->Inf);//pSetupFreeWithTag('fniL')
            MyFree(Context);//pSetupFree
            return ERROR_NOT_ENOUGH_MEMORY;
        }
    }

    Context->Inf->InfStyle = 2;
    FileImageEnd = &FileImage[CharCount];

    if (PreprocessData->StringsSection)
    {
        SectionData[0][0] = PreprocessData->StringsSection;
        SectionData[0][1] = PreprocessData->StringsSectionEnd;

        Line[0] = PreprocessData->StringsSectionLine;

        MaxIdx = 1;
        ERR("ParseNewInf: [0][0] %X, [0][1] %X, Line[0] %d, MaxIdx 1\n", SectionData[0][0], SectionData[0][1], PreprocessData->StringsSectionLine);

        if (PreprocessData->StringsSection > FileImage)
        {
            SectionData[1][0] = FileImage;
            SectionData[1][1] = PreprocessData->StringsSection;

            Line[1] = 1;

            MaxIdx = 2;
            ERR("ParseNewInf: [1][0] %X, [1][1] %X, Line[1] %d, MaxIdx 2\n", SectionData[1][0], SectionData[1][1], 1);
        }

        if (PreprocessData->StringsSectionEnd < FileImageEnd)
        {
            SectionData[MaxIdx][0] = PreprocessData->StringsSectionEnd;
            SectionData[MaxIdx][1] = FileImageEnd;

            Line[MaxIdx] = PreprocessData->StringsSectionEndLine;

            ERR("ParseNewInf: [%d][0] %X, [%d][1] %X, Line[%d] %d, MaxIdx %d\n", MaxIdx, SectionData[MaxIdx][0], MaxIdx, SectionData[MaxIdx][1], MaxIdx, Line[MaxIdx], MaxIdx+1);
            MaxIdx++;
        }
    }
    else
    {
        SectionData[0][0] = FileImage;
        SectionData[0][1] = &FileImage[CharCount];

        Line[0] = 1;

        MaxIdx = 1;

        ERR("ParseNewInf: [0][0] %X, [0][1] %X, Line[0] 1, MaxIdx 1\n", SectionData[0][0], SectionData[0][1]);
    }

    Err = ERROR_SUCCESS;

    //_SEH2_TRY

    for (ix = 0; Err == ERROR_SUCCESS && ix < MaxIdx; ix++)
    {
        CurrentLine = SectionData[ix][0];
        Context->SectionEnd = SectionData[ix][1];
        Context->ErrorLineNumber = Line[ix];

        do
            Err = ParseGenericLine(Context, &CurrentLine, &ParseResult);
        while (Err == ERROR_SUCCESS && !ParseResult);
    }

    //_SEH2_EXCEPT
    //_SEH2_END;

    if (Err != ERROR_SUCCESS)
    {
        ERR("ParseNewInf: Err %X\n", Err);
        *OutErrorLine = Context->ErrorLineNumber;
        FreeInfOrPnfStructures(Context->Inf);
        MyFree(Context->Inf);//pSetupFreeWithTag('fniL')
        MyFree(Context);//pSetupFree
        return Err;
    }

    Err = ERROR_SUCCESS;

    Context->Inf->SectionBlockSize = (Context->Inf->SectionCount * sizeof(INF_SECTION));
    Context->Inf->SectionBlock = MyRealloc(Context->Inf->SectionBlock, Context->Inf->SectionBlockSize);//pSetupRealloc

    Context->Inf->LineBlockSize = (Context->LineBlockCount * sizeof(INF_LINE));
    Context->Inf->LineBlock = MyRealloc(Context->Inf->LineBlock, Context->Inf->LineBlockSize);

    Context->Inf->ValueBlockSize = (Context->ValueBlockCount * 4);
    Context->Inf->ValueBlock = MyRealloc(Context->Inf->ValueBlock, Context->Inf->ValueBlockSize);

    _pSpUtilsStringTableTrim(Context->Inf->StringTable);

    if (!Context->Inf->OsLoaderPath)
    {
        InfSection = InfLocateSection(Context->Inf, L"DestinationDirs", 0);
        if (InfSection)
        {
            for (ix = 0; InfLocateLine(Context->Inf, InfSection, 0, &ix, &InfLine); ix++)
            {
                FieldString = InfGetField(Context->Inf, InfLine, 1, NULL);
                if (!FieldString)
                    continue;

                DirId = wcstoul(FieldString, &EndPtr, 10);
                if (DirId == 30 || DirId == 54) // DIRID_BOOT // DIRID_LOADER
                {
                    if (!Context->OsLoaderPath)
                    {
                        Err = pSetupGetOsLoaderDriveAndPath(0, Context->Buffer, 0x1001, &PathLength);
                        if (Err != ERROR_SUCCESS)
                        {
                            ERR("ParseNewInf: Err %X\n", Err);
                            FreeInfOrPnfStructures(Context->Inf);
                            MyFree(Context->Inf);//pSetupFreeWithTag('fniL')
                            MyFree(Context);//pSetupFree
                            return Err;
                        }

                        Context->OsLoaderPath = MyMalloc(PathLength * sizeof(WCHAR));//MyDebugMalloc
                        if (!Context->OsLoaderPath)
                        {
                            ERR("ParseNewInf: ERROR_NOT_ENOUGH_MEMORY\n");
                            FreeInfOrPnfStructures(Context->Inf);
                            MyFree(Context->Inf);//pSetupFreeWithTag('fniL')
                            MyFree(Context);//pSetupFree
                            return ERROR_NOT_ENOUGH_MEMORY;
                        }

                        CopyMemory(Context->OsLoaderPath, Context->Buffer, (PathLength * sizeof(WCHAR)));
                        Err = ERROR_SUCCESS;
                    }

                    Context->Inf->OsLoaderPath = Context->OsLoaderPath;

                    break;
                }
            }
        }
    }

    if (!Context->Inf->OsLoaderPath && Context->OsLoaderPath)
        MyFree(Context->OsLoaderPath);//pSetupFree

    *OutInf = Context->Inf;

    MyFree(Context);//pSetupFree

    ERR("ParseNewInf: '%S' ret %X(%d)\n", InfPath, Err, Err);
    return Err;
}

PWCHAR WINAPI pSetupGetVersionDatum(PVERSION_NODE Node, PWCHAR FindName)
{
    PWCHAR String;
    DWORD Length;
    WORD ix;

    String = Node->DataBlock;

    for (ix = 0; ix < Node->DatumCount; ix++)
    {
        Length = (lstrlenW(String) + 1);

        if (!lstrcmpiW(String, FindName))
        {
            ERR("pSetupGetVersionDatum: ret '%S' for '%S'\n", &String[Length], FindName);
            return &String[Length];
        }

        String += (Length + lstrlenW(&String[Length]) + 1);
    }

    ERR("pSetupGetVersionDatum: ret NULL for '%S'\n", FindName);
    return NULL;
}

DWORD WINAPI AddDatumToVersionBlock(PVERSION_NODE Node, PWCHAR VersionName, PWCHAR Version)
{
    PWCHAR NewDataBlock;
    DWORD VersionLength;
    DWORD NameLength;
    DWORD NewSize;

    ERR("AddDatumToVersionBlock: %X, '%S', '%S'\n", Node, VersionName, Version);

    NameLength = (lstrlenW(VersionName) + 1);
    VersionLength = (lstrlenW(Version) + 1);

    NewSize = (Node->DataSize + ((NameLength + VersionLength) * sizeof(WCHAR)));

    if (Node->DataBlock)
    {
        NewDataBlock = MyRealloc(Node->DataBlock, NewSize);//pSetupReallocWithTag, 'dbvL'
        if (!NewDataBlock)
        {
            ERR("AddDatumToVersionBlock: MyRealloc() failed\n");
            return FALSE;
        }
    }
    else
    {
        NewDataBlock = MyMalloc(NewSize);//MyDebugMalloc, 'dbvL'
        if (!NewDataBlock)
        {
            ERR("AddDatumToVersionBlock: MyMalloc() failed\n");
            return FALSE;
        }
    }

    lstrcpyW(Add2Ptr(NewDataBlock, Node->DataSize), VersionName);
    Node->DataSize += (NameLength * sizeof(WCHAR));

    lstrcpyW(Add2Ptr(NewDataBlock, Node->DataSize), Version);
    Node->DataSize += (VersionLength * sizeof(WCHAR));

    Node->DatumCount++;
    Node->DataBlock = NewDataBlock;

    return TRUE;
}

DWORD ProcessNewInfVersionBlock(PINF_FILE InfFile)
{
    PINF_SECTION InfSection;
    PINF_LINE InfLine;
    DWORD ix;

    ERR("ProcessNewInfVersionBlock: %X (%X)\n", InfFile, InfFile->Flags);

    InfSection = InfLocateSection(InfFile, L"Version", NULL);
    if (!InfSection)
    {
        ERR("ProcessNewInfVersionBlock: ERROR_SUCCESS\n");
        return ERROR_SUCCESS;
    }

    InfLine = &InfFile->LineBlock[InfSection->OffsetToLineBlock];

    for (ix = 0; ix < InfSection->LinesInSection; ix++)
    {
        if (InfLine->Flags & 1)
        {
            ASSERT(InfLine->NumberOfValues > 2);

            if (!AddDatumToVersionBlock(&InfFile->VersionBlock,
                                        _pSpUtilsStringTableStringFromId(InfFile->StringTable, InfFile->ValueBlock[InfLine->OffsetToValueBlock + 1]),
                                        _pSpUtilsStringTableStringFromId(InfFile->StringTable, InfFile->ValueBlock[InfLine->OffsetToValueBlock + 2])))
            {
                ERR("ProcessNewInfVersionBlock: ERROR_NOT_ENOUGH_MEMORY\n");
                return ERROR_NOT_ENOUGH_MEMORY;
            }
        }

        InfLine++;
    }

    return ERROR_SUCCESS;
}

DWORD ProcessOldInfVersionBlock(PINF_FILE InfFile)
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    return 0;
}

DWORD WINAPI CreateInfVersionNode(PINF_FILE InfFile, LPCWSTR Filename, PFILETIME FileTime)
{
    DWORD FilenameSize;
    DWORD Err;

    ASSERT(!(InfFile->VersionBlock.DataBlock));
    ASSERT(!(InfFile->VersionBlock.DataSize));
    ASSERT(!(InfFile->VersionBlock.DatumCount));

    FilenameSize = ((lstrlenW(Filename) + 2) * sizeof(WCHAR));

    InfFile->VersionBlock.FileTime = *FileTime;
    InfFile->VersionBlock.FilenameSize = FilenameSize;

    CopyMemory(InfFile->VersionBlock.Filename, Filename, FilenameSize);

    if (InfFile->InfStyle == 2)
        Err = ProcessNewInfVersionBlock(InfFile);
    else
        Err = ProcessOldInfVersionBlock(InfFile);

    return Err;
}

BOOL AlignForNextBlock(HANDLE File, DWORD ByteCount)
{
    DWORD BytesWritten;
    DWORD ix;
    BYTE byte = 0;

    ASSERT(ByteCount < INF_ALIGNMENT);

    for (ix = 0; ix < ByteCount; ix++)
    {
        if (!WriteFile(File, &byte, sizeof(byte), &BytesWritten, NULL))
        {
            ERR("AlignForNextBlock: ret FALSE\n");
            return FALSE;
        }

        ASSERT(BytesWritten == sizeof(byte));
    }

    return TRUE;
}

DWORD WINAPI SavePnf(PCWSTR FileName, PINF_FILE InfFile)
{
    WCHAR PnfNameBuffer[260];
    PNF_HEADER PnfHeader;
    PCWSTR FileTitle;
    PVOID DataBlock;
    PWCHAR pExt;
    HANDLE File;
    DWORD OriginalInfNameLen;
    DWORD OsLoaderPathLen;
    DWORD WinDirPathLen;
    DWORD SourcePathLen;
    DWORD BytesWritten;
    DWORD Size;
    DWORD Err;

    ERR("SavePnf: '%S' (%X)\n", FileName, InfFile);

    if (GlobalSetupFlags & 0x40)
    {
        ERR("SavePnf: GlobalSetupFlags %X\n", GlobalSetupFlags);
        InfFile->Flags |= 2;
        return ERROR_SUCCESS;
    }

    lstrcpynW(PnfNameBuffer, FileName, 260);
    FileTitle = pSetupGetFileTitle(PnfNameBuffer);

    pExt = wcsrchr(FileTitle, '.');
    if (!pExt)
        pExt = &PnfNameBuffer[lstrlenW(PnfNameBuffer)];

    lstrcpynW(pExt, L".PNF", (260 - (pExt - PnfNameBuffer)));

    File = CreateFileW(PnfNameBuffer, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (File == INVALID_HANDLE_VALUE)
    {
        Err = GetLastError();
        ERR("SavePnf: CreateFileW() failed (%X)\n", Err);
        return Err;
    }

    Err = ERROR_SUCCESS;

    //_SEH2_TRY

    ZeroMemory(&PnfHeader, sizeof(PnfHeader));

    PnfHeader.InfStyle = InfFile->InfStyle;
    PnfHeader.Flags = 1;

    if (InfFile->HasStrings)
        PnfHeader.Flags = 3;

    if (InfFile->MediaType == 2)
        PnfHeader.Flags |= 4;

    if (InfFile->Flags & 1)
        PnfHeader.Flags |= 8;

    if (InfFile->Flags & 4)
        PnfHeader.Flags |= 0x40;

    if (OsVersionInfo.dwPlatformId == 2) // OSVersionInfo
        PnfHeader.Flags |= ((OsVersionInfo.wSuiteMask << 16) | 0x80);

    if (!(GlobalSetupFlags & 0x10))
    {
        ERR("SavePnf: FIXME _VerifyFile()\n");PnfHeader.Flags |= 0x20;InfFile->Flags |= 2;
        //ASSERT(0);
        //FIXME...
        PnfHeader.Flags |= 0x0100;
        //FlushWVTCache();
    }

    PnfHeader.Ver = 0x0101;
    PnfHeader.HashArraySize = 509;
    PnfHeader.Locale = LOWORD(InfFile->Locale);

    Size = INF_ALIGN(sizeof(PnfHeader));
    PnfHeader.OffsetToOsPath = Size;

    WinDirPathLen = ((lstrlenW(OsDirectory) + 1) * sizeof(WCHAR));
    Size += INF_ALIGN(WinDirPathLen);

    if (InfFile->OsLoaderPath)
    {
        PnfHeader.OsLoaderPathLen = Size;
        OsLoaderPathLen = ((lstrlenW(InfFile->OsLoaderPath) + 1) * sizeof(WCHAR));
    }
    else
    {
        OsLoaderPathLen = 0;
    }

    Size += INF_ALIGN(OsLoaderPathLen);
    PnfHeader.OffsetToStringTableDataBlock = Size;

    PnfHeader.StringTableBlockSize = _pSpUtilsStringTableGetDataBlock(InfFile->StringTable, &DataBlock);
    Size += INF_ALIGN(PnfHeader.StringTableBlockSize);
    PnfHeader.OffsetToVersionDataBlock = Size;

    PnfHeader.FileTime = InfFile->VersionBlock.FileTime;

    PnfHeader.DatumCount = InfFile->VersionBlock.DatumCount;
    PnfHeader.InfVersionDataSize = InfFile->VersionBlock.DataSize;

    Size += INF_ALIGN(PnfHeader.InfVersionDataSize);
    PnfHeader.OffsetToSectionBlock = Size;

    PnfHeader.SectionCount = InfFile->SectionCount;

    PnfHeader.InfSectionBlockSize = InfFile->SectionBlockSize;
    Size += INF_ALIGN(PnfHeader.InfSectionBlockSize);
    PnfHeader.OffsetToLineBlock = Size;

    PnfHeader.InfLineBlockSize = InfFile->LineBlockSize;
    Size += INF_ALIGN(PnfHeader.InfLineBlockSize);
    PnfHeader.OffsetToValueBlock = Size;

    PnfHeader.InfValueBlockSize = InfFile->ValueBlockSize;
    Size += INF_ALIGN(PnfHeader.InfValueBlockSize);

    if (InfFile->SourcePath)
    {
        PnfHeader.SourcePathLen = Size;
        SourcePathLen = ((lstrlenW(InfFile->SourcePath) + 1) * sizeof(WCHAR));
        Size += INF_ALIGN(SourcePathLen);
    }
    else
    {
        PnfHeader.SourcePathLen = 0;
    }

    if (InfFile->OriginalInfName)
    {
        PnfHeader.OriginalInfNameLen = Size;

        OriginalInfNameLen = ((lstrlenW(InfFile->OriginalInfName) + 1) * sizeof(WCHAR));
        Size += INF_ALIGN(OriginalInfNameLen);
    }
    else
    {
        PnfHeader.OriginalInfNameLen = 0;
    }

    PnfHeader.SubstValueCount = InfFile->SubstValueCount;

    if (PnfHeader.SubstValueCount)
        PnfHeader.OffsetToSubstList = Size;
    else
        PnfHeader.OffsetToSubstList = 0;

    Size = 0;
    if (!WriteFile(File, &PnfHeader, sizeof(PnfHeader), &BytesWritten, NULL))
    {
        Err = GetLastError();
        ERR("SavePnf: Err %X\n", Err);
        goto Finish;
    }

    ASSERT(BytesWritten == sizeof(PnfHeader));
    Size = BytesWritten;

    if (!AlignForNextBlock(File, (PnfHeader.OffsetToOsPath - BytesWritten)))
    {
        Err = GetLastError();
        ERR("SavePnf: Err %X\n", Err);
        goto Finish;
    }

    Size = PnfHeader.OffsetToOsPath;
    if (!WriteFile(File, OsDirectory, WinDirPathLen, &BytesWritten, NULL))
    {
        Err = GetLastError();
        ERR("SavePnf: Err %X\n", Err);
        goto Finish;
    }

    ASSERT(BytesWritten == WinDirPathLen);
    Size += BytesWritten;

    if (InfFile->OsLoaderPath)
    {
        if (!AlignForNextBlock(File, (PnfHeader.OsLoaderPathLen - Size)))
        {
            Err = GetLastError();
            ERR("SavePnf: Err %X\n", Err);
            goto Finish;
        }

        Size = PnfHeader.OsLoaderPathLen;
        if (!WriteFile(File, InfFile->OsLoaderPath, OsLoaderPathLen, &BytesWritten, NULL))
        {
            Err = GetLastError();
            ERR("SavePnf: Err %X\n", Err);
            goto Finish;
        }

        ASSERT(BytesWritten == OsLoaderPathLen);
        Size += BytesWritten;
    }

    if (!AlignForNextBlock(File, (PnfHeader.OffsetToStringTableDataBlock - Size)))
    {
        Err = GetLastError();
        ERR("SavePnf: Err %X\n", Err);
        goto Finish;
    }

    Size = PnfHeader.OffsetToStringTableDataBlock;
    if (!WriteFile(File, DataBlock, PnfHeader.StringTableBlockSize, &BytesWritten, NULL))
    {
        Err = GetLastError();
        ERR("SavePnf: Err %X\n", Err);
        goto Finish;
    }

    ASSERT(BytesWritten == PnfHeader.StringTableBlockSize);
    Size += BytesWritten;

    if (!AlignForNextBlock(File, (PnfHeader.OffsetToVersionDataBlock - Size)))
    {
        Err = GetLastError();
        ERR("SavePnf: Err %X\n", Err);
        goto Finish;
    }

    Size = PnfHeader.OffsetToVersionDataBlock;
    if (!WriteFile(File, InfFile->VersionBlock.DataBlock, PnfHeader.InfVersionDataSize, &BytesWritten, NULL))
    {
        Err = GetLastError();
        ERR("SavePnf: Err %X\n", Err);
        goto Finish;
    }

    ASSERT(BytesWritten == PnfHeader.InfVersionDataSize);
    Size += BytesWritten;

    if (!AlignForNextBlock(File, (PnfHeader.OffsetToSectionBlock - Size)))
    {
        Err = GetLastError();
        ERR("SavePnf: Err %X\n", Err);
        goto Finish;
    }

    Size = PnfHeader.OffsetToSectionBlock;
    if (!WriteFile(File, InfFile->SectionBlock, PnfHeader.InfSectionBlockSize, &BytesWritten, NULL))
    {
        Err = GetLastError();
        ERR("SavePnf: Err %X\n", Err);
        goto Finish;
    }

    ASSERT(BytesWritten == PnfHeader.InfSectionBlockSize);
    Size += BytesWritten;

    if (!AlignForNextBlock(File, (PnfHeader.OffsetToLineBlock - Size)))
    {
        Err = GetLastError();
        ERR("SavePnf: Err %X\n", Err);
        goto Finish;
    }

    Size = PnfHeader.OffsetToLineBlock;
    if (!WriteFile(File, InfFile->LineBlock, PnfHeader.InfLineBlockSize, &BytesWritten, NULL))
    {
        Err = GetLastError();
        ERR("SavePnf: Err %X\n", Err);
        goto Finish;
    }

    ASSERT(BytesWritten == PnfHeader.InfLineBlockSize);
    Size += BytesWritten;

    if (!AlignForNextBlock(File, (PnfHeader.OffsetToValueBlock - Size)))
    {
        Err = GetLastError();
        ERR("SavePnf: Err %X\n", Err);
        goto Finish;
    }

    Size = PnfHeader.OffsetToValueBlock;
    if (!WriteFile(File, InfFile->ValueBlock, PnfHeader.InfValueBlockSize, &BytesWritten, NULL))
    {
        Err = GetLastError();
        ERR("SavePnf: Err %X\n", Err);
        goto Finish;
    }

    ASSERT(BytesWritten == PnfHeader.InfValueBlockSize);
    Size += BytesWritten;

    if (InfFile->SourcePath)
    {
        if (!AlignForNextBlock(File, (PnfHeader.SourcePathLen - Size)))
        {
            Err = GetLastError();
            ERR("SavePnf: Err %X\n", Err);
            goto Finish;
        }

        Size = PnfHeader.SourcePathLen;
        if (!WriteFile(File, InfFile->SourcePath, SourcePathLen, &BytesWritten, NULL))
        {
            Err = GetLastError();
            ERR("SavePnf: Err %X\n", Err);
            goto Finish;
        }

        ASSERT(BytesWritten == SourcePathLen);
        Size += BytesWritten;
    }

    if (InfFile->OriginalInfName)
    {
        if (!AlignForNextBlock(File, (PnfHeader.OriginalInfNameLen - Size)))
        {
            Err = GetLastError();
            ERR("SavePnf: Err %X\n", Err);
            goto Finish;
        }

        Size = PnfHeader.OriginalInfNameLen;
        if (!WriteFile(File, InfFile->OriginalInfName, OriginalInfNameLen, &BytesWritten, NULL))
        {
            Err = GetLastError();
            ERR("SavePnf: Err %X\n", Err);
            goto Finish;
        }

        ASSERT(BytesWritten == OriginalInfNameLen);
        Size += BytesWritten;
    }

    if (PnfHeader.SubstValueCount)
    {
        if (!AlignForNextBlock(File, (PnfHeader.OffsetToSubstList - Size)))
        {
            Err = GetLastError();
            ERR("SavePnf: Err %X\n", Err);
            goto Finish;
        }

        if (!WriteFile(File, InfFile->SubstListHead, (PnfHeader.SubstValueCount * sizeof(STRINGSUBST_NODE)), &BytesWritten, NULL))
        {
            Err = GetLastError();
            ERR("SavePnf: Err %X\n", Err);
            goto Finish;
        }

        ASSERT(BytesWritten == (PnfHeader.SubstValueCount * sizeof(STRINGSUBST_NODE)));
    }

Finish:
    //_SEH2_EXCEPT
    //_SEH2_END;

    CloseHandle(File);

    if (Err != ERROR_SUCCESS)
    {
        ERR("SavePnf: Err %X\n", Err);
        DeleteFileW(PnfNameBuffer);
    }

    return Err;
}

VOID FreeInfFile(PINF_FILE InfFile)
{
    if (BeginSynchronizedAccess(&InfFile->PrivateResource))
    {
        DestroyPrivateResource(&InfFile->PrivateResource);
        FreeInfOrPnfStructures(InfFile);
        MyFree(InfFile);//pSetupFreeWithTag('fniL')
    }
}

PINF_FILE WINAPI DuplicateLoadedInfDescriptor(PINF_FILE InfFile)
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    return 0;
}

VOID WINAPI ReplaceLoadedInfDescriptor(PINF_FILE InfFile, PINF_FILE NewInfFile)
{
    FreeInfOrPnfStructures(InfFile);
    CopyMemory(InfFile, NewInfFile, sizeof(*InfFile));
    MyFree(NewInfFile);//pSetupFreeWithTag('fniL')
}

DWORD WINAPI ApplyNewVolatileDirIdsToInfs(PINF_FILE InfFile1, PINF_FILE InfFile2)
{
    PINF_PARSE_DATA InfParse = NULL;
    PCWSTR TemplateString;
    PINF_FILE NewInfFile;
    PINF_FILE inf;
    DWORD TypeSubst;
    DWORD ix;
    LONG Id;

    ERR("ApplyNewVolatileDirIdsToInfs: %X, %X\n", InfFile1, InfFile2);

    if (InfFile2)
        inf = InfFile2;
    else
        inf = InfFile1;

    while (inf)
    {
        if (!(inf->SubstValueCount))
            continue;

        if (inf->File != INVALID_HANDLE_VALUE)
        {
            NewInfFile = DuplicateLoadedInfDescriptor(inf);
            if (!NewInfFile)
            {
                ERR("ApplyNewVolatileDirIdsToInfs: ERROR_NOT_ENOUGH_MEMORY\n");

                if (InfParse)
                    MyFree(InfParse);//pSetupFree

                return ERROR_NOT_ENOUGH_MEMORY;
            }

            ReplaceLoadedInfDescriptor(inf, NewInfFile);
        }

        for (ix = 0; ix < inf->SubstValueCount; ix++)
        {
            TemplateString = _pSpUtilsStringTableStringFromId(inf->StringTable, inf->SubstListHead[ix].Id);
            ASSERT(TemplateString);

            if (!InfParse)
            {
                InfParse = MyMalloc(sizeof(*InfParse));//MyDebugMalloc
                if (!InfParse)
                {
                    ERR("ApplyNewVolatileDirIdsToInfs: ERROR_NOT_ENOUGH_MEMORY\n");
                    return ERROR_NOT_ENOUGH_MEMORY;
                }
                ZeroMemory(InfParse, sizeof(*InfParse));
            }

            InfParse->Inf = InfFile1;
            InfParse->IsVolatileDirIds = TRUE;

            ProcessForSubstitutions(InfParse, TemplateString, &TypeSubst);

            Id = _pSpUtilsStringTableAddString(inf->StringTable,
                                               InfParse->Buffer,
                                               ((inf->SubstListHead[ix].IsNotIgnoreCase ? 1 : 0) | 2),
                                               NULL,
                                               0);
            if (Id == -1)
            {
                ERR("ApplyNewVolatileDirIdsToInfs: ERROR_NOT_ENOUGH_MEMORY\n");
                MyFree(InfParse);//pSetupFree
                return ERROR_NOT_ENOUGH_MEMORY;
            }

            inf->ValueBlock[inf->SubstListHead[ix].OffsetToValue] = Id;
        }

        if (InfFile2)
            break;

        inf = inf->Next;
    }

    if (InfParse)
        MyFree(InfParse);//pSetupFree

    return ERROR_SUCCESS;
}

DWORD WINAPI ParseOldInf(PWCHAR FileImage, DWORD CharCount, PVOID LogContext, PINF_FILE* OutInf, UINT* OutErrorLine)
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    ASSERT(FALSE);
    return 0;
}

DWORD WINAPI
LoadInfFile(PCWSTR FileName,
            WIN32_FIND_DATAW* OutFindData,
            DWORD InfStyle,
            DWORD Flags,
            PWCHAR ClassGuidName,
            PWCHAR InfSourcePath,
            LPCWSTR OriginalInfName,
            PINF_FILE AppendInf,
            PVOID InLogContext,
            PINF_FILE* OutInfFile,
            PUINT OutErrorLine,
            BOOL* OutPnfWasUsed)
{
    READ_TEXT_FILE_CONTEXT ReadContext;
    PREPROCESS_INF_DATA PreprocessData;
    PINF_FILE InfFile;
    PINF_FILE PrevInf;
    PWCHAR InfOriginalNameToMigrate;
    PWCHAR InfSourcePathToMigrate;
    PWCHAR OsLoaderPath = NULL;
    PWCHAR InfPath;
    HANDLE File;
    PVOID LogContext = NULL;
    DWORD InfSourcePathToMigrateMediaType = 0;
    ULONG Locale;
    DWORD Err;
    BOOL IsPnfWasCreated = FALSE;
    BOOL IsPnfWasOpened = FALSE;
    BOOL IsWindows95Inf;
    BOOL IsSavePnf;

    ERR("LoadInfFile: '%S', %X, %X\n", FileName, Flags, AppendInf);

    IsSavePnf = ((Flags & 2) == 2);

    ASSERT(!(AppendInf && OutPnfWasUsed));
    ASSERT(!(AppendInf && (Flags & 4))); // LDINF_FLAG_IGNORE_VOLATILE_DIRIDS

    *OutErrorLine = 0;

    if (OutPnfWasUsed)
        *OutPnfWasUsed = FALSE;

    if (OutFindData->nFileSizeHigh)
    {
        ERR("LoadInfFile: ERROR_GENERAL_SYNTAX\n");
        return ERROR_GENERAL_SYNTAX;
    }

    if (!OutFindData->nFileSizeLow)
    {
        ERR("LoadInfFile: ERROR_GENERAL_SYNTAX\n");
        return ERROR_GENERAL_SYNTAX;
    }

    if (!AppendInf)
    {
        Locale = (WORD)GetThreadLocale();
    }
    else
    {
        if (AppendInf->InfStyle & INF_STYLE_OLDNT)
        {
            ERR("LoadInfFile: ERROR_WRONG_INF_STYLE\n");
            return ERROR_WRONG_INF_STYLE;
        }

        InfFile = AppendInf;

        while (TRUE)
        {
            if (!lstrcmpiW(AppendInf->VersionBlock.Filename, FileName))
            {
                ERR("LoadInfFile: ret ERROR_SUCCESS for '%S'\n", FileName);
                *OutInfFile = AppendInf;
                return ERROR_SUCCESS;
            }

            if (InfFile->OsLoaderPath)
            {
                if (OsLoaderPath)
                {
                    ASSERT(!lstrcmpiW(InfFile->OsLoaderPath, OsLoaderPath));//lstrcmpi
                }
                else
                {
                    OsLoaderPath = InfFile->OsLoaderPath;
                }
            }

            PrevInf = InfFile;
            InfFile = InfFile->Next;

            if (!InfFile)
            {
                Locale = AppendInf->Locale;
                break;
            }
        }
    }

    //InheritLogContext(InLogContext, &LogContext);

    if (!(Flags & 0x10))
    {
        if (!InfSourcePath && !(Flags & 0x20))
            Flags |= 0x40;

        if (LoadPrecompiledInf(FileName,
                               &OutFindData->ftLastWriteTime,
                               OsLoaderPath,
                               Locale,
                               Flags,
                               LogContext,
                               &InfFile,
                               &InfSourcePathToMigrate,
                               &InfSourcePathToMigrateMediaType,
                               &InfOriginalNameToMigrate))
        {
            if (!(InfFile->InfStyle & (WORD)InfStyle))
            {
                ERR("LoadInfFile: ERROR_WRONG_INF_STYLE\n");
                FreeInfFile(InfFile);
                //DeleteLogContext(LogContext);
                return ERROR_WRONG_INF_STYLE;
            }

            if (AppendInf)
            {
                InfFile->Prev = PrevInf;
                PrevInf->Next = InfFile;
            }

            IsPnfWasOpened = TRUE;

            if (OutPnfWasUsed)
                *OutPnfWasUsed = TRUE;

            Err = ERROR_SUCCESS;
            goto Finish;
        }

        Err = GetLastError();
        if (Err == ERROR_SHARING_VIOLATION || Err == ERROR_LOCK_VIOLATION)
        {
            ERR("LoadPrecompiledInf: Err %X\n", Err);
            IsSavePnf = FALSE;
        }

        if (InfSourcePathToMigrateMediaType)
        {
            InfSourcePath = InfSourcePathToMigrate;

            if (InfSourcePathToMigrateMediaType == 1)
                Flags &= ~0x20;
            else
                Flags |= 0x20;

            OriginalInfName = InfOriginalNameToMigrate;
        }
    }

    File = CreateFileW(FileName, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (File == INVALID_HANDLE_VALUE)
    {
        Err = GetLastError();
        ERR("LoadPrecompiledInf: Err %X\n", Err);
        goto Exit;
    }

    Err = ReadAsciiOrUnicodeTextFile(File, &ReadContext, LogContext);
    if (Err != ERROR_SUCCESS)
    {
        ERR("LoadPrecompiledInf: Err %X\n", Err);
        goto Finish;
    }

    InfFile = NULL;

    Err = PreprocessInf(ReadContext.Buffer,
                        &ReadContext.CharCount,
                        ((Flags & 1) == 1),
                        ClassGuidName,
                        Locale,
                        LogContext,
                        FileName,
                        &IsWindows95Inf,
                        &PreprocessData);

    if (Err == ERROR_SUCCESS)
    {
        Err = ERROR_WRONG_INF_STYLE;

        if (IsWindows95Inf)
        {
            if (InfStyle & INF_STYLE_WIN4)
            {
                if (!(Flags & 0x20))
                    InfPath = InfSourcePath;
                else
                    InfPath = L"A:\\";

                Err = ParseNewInf(ReadContext.Buffer,
                                  ReadContext.CharCount,
                                  InfPath,
                                  OsLoaderPath,
                                  LogContext,
                                  &InfFile,
                                  OutErrorLine,
                                  &PreprocessData);
            }
        }
        else if (!AppendInf && (InfStyle & INF_STYLE_OLDNT))
        {
            Err = ParseOldInf(ReadContext.Buffer, ReadContext.CharCount, LogContext, &InfFile, OutErrorLine);
        }
    }

    DestroyTextFileReadBuffer(&ReadContext);

    if (Err != ERROR_SUCCESS)
    {
        ERR("LoadPrecompiledInf: Err %X\n", Err);
        goto Finish;
    }

    *OutErrorLine = 0;

    Err = CreateInfVersionNode(InfFile, FileName, &OutFindData->ftLastWriteTime);
    if (Err != ERROR_SUCCESS)
    {
        ERR("LoadPrecompiledInf: Err %X\n", Err);
        FreeInfFile(InfFile);
        goto Finish;
    }

    InfFile->MediaType = ((Flags & 0x20) ? 2 : 1);

    if (InfSourcePath)
    {
        InfFile->SourcePath = pSetupDuplicateString(InfSourcePath);//TrackedDuplicateString
        if (!InfFile->SourcePath)
        {
            ERR("LoadPrecompiledInf: ERROR_NOT_ENOUGH_MEMORY\n");
            Err = ERROR_NOT_ENOUGH_MEMORY;
            FreeInfFile(InfFile);
            goto Finish;
        }
    }

    if (OriginalInfName)
    {
        ASSERT(lstrcmpiW(OriginalInfName, pSetupGetFileTitle(FileName)));//lstrcmpi

        InfFile->OriginalInfName = pSetupDuplicateString(OriginalInfName);//TrackedDuplicateString
        if (!InfFile->OriginalInfName)
        {
            ERR("LoadInfFile: ERROR_NOT_ENOUGH_MEMORY\n");
            Err = ERROR_NOT_ENOUGH_MEMORY;
            FreeInfFile(InfFile);
            goto Finish;
        }
    }

    InfFile->Locale = Locale;

    if (Flags & 0x80)
        InfFile->Flags = 4;

    if (IsSavePnf)
    {
        Err = SavePnf(FileName, InfFile);

        if (Err == ERROR_SUCCESS)
        {
            IsPnfWasCreated = TRUE;

            if (OutPnfWasUsed)
                *OutPnfWasUsed = TRUE;
        }
        else if ((Err != ERROR_SHARING_VIOLATION && Err != ERROR_LOCK_VIOLATION) || !(Flags & 0x0100))
        {
            ERR("LoadPrecompiledInf: Err %X\n", Err);

            if (!(Flags & 0x10))
                Err = ERROR_SUCCESS;
        }
        else
        {
            Err = ERROR_SUCCESS;
        }
    }

    if (Err != ERROR_SUCCESS)
    {
        ERR("LoadPrecompiledInf: Err %X\n", Err);
        FreeInfFile(InfFile);
        goto Finish;
    }

    if (AppendInf)
    {
        InfFile->Prev = PrevInf;
        PrevInf->Next = InfFile;
    }

Finish:

    if (AppendInf)
    {
        if (Err == ERROR_SUCCESS)
        {
            if (AppendInf->UserDirIdList.Count || (InfFile->Flags & 1))
            {
                Err = ApplyNewVolatileDirIdsToInfs(AppendInf, InfFile);

                if (Err != ERROR_SUCCESS)
                {
                    ASSERT(InfFile->Prev);
                    InfFile->Prev->Next = InfFile->Next;
                    FreeInfFile(InfFile);
                }
                else
                {
                    *OutInfFile = AppendInf;
                }
            }
            else
            {
                *OutInfFile = AppendInf;
            }
        }
    }
    else if (Err == ERROR_SUCCESS)
    {
        if ((InfFile->Flags & 1) && !(Flags & 4))
        {
            Err = ApplyNewVolatileDirIdsToInfs(InfFile, NULL);
        }

        if (Err == ERROR_SUCCESS)
            *OutInfFile = InfFile;
        else
            FreeInfFile(InfFile);
    }

    if (Err == ERROR_SUCCESS)
    {
        if (IsPnfWasOpened)
        {
            //pSetupWriteLogEntry(LogContext, 112, 0xEE4D, 0, FileName, Locale);
            ERR("LoadInfFile: Opened the PNF file of '%S' (Language = %04X.)\n", FileName, Locale);
        }
        else if (IsPnfWasCreated)
        {
            //pSetupWriteLogEntry(LogContext, 112, 0xEE72, 0, FileName, Locale);
            ERR("LoadInfFile: Opened INF '%S', PNF created (Language = %04X.)\n", FileName, Locale);
        }
        else
        {
            //pSetupWriteLogEntry(LogContext, 112, 0xEE6F, 0, FileName, Locale);
            ERR("LoadInfFile: Opened INF '%S', PNF not created (Language = %04X.)\n", FileName, Locale);
        }
    }

Exit:

    if (InfSourcePathToMigrateMediaType)
    {
        if (InfSourcePathToMigrate)
            MyFree(InfSourcePathToMigrate);//pSetupFree

        if (InfOriginalNameToMigrate)
            MyFree(InfOriginalNameToMigrate);//pSetupFree
    }

    //DeleteLogContext(LogContext);

    if (Err != ERROR_SUCCESS)
    {
        ERR("LoadInfFile: ret Err %X for '%S'\n", Err, FileName);
    }

    return Err;
}

PINF_LINE WINAPI InfLineFromContext(PINFCONTEXT Context)
{
    PINF_FILE InfFile = Context->Inf;
    PINF_FILE Inf = Context->CurrentInf;
    PINF_LINE InfLine;

    if (!BeginSynchronizedAccess(&InfFile->PrivateResource))
    {
        ERR("InfLineFromContext: ret NULL\n");
        return NULL;
    }

    InfLine = &Inf->LineBlock[Inf->SectionBlock[Context->Section].OffsetToLineBlock + Context->Line];

    EndSynchronizedAccess(&InfFile->PrivateResource);

    return InfLine;
}

BOOL WINAPI ClassGuidFromInfVersionNode(PVERSION_NODE VersionNode, GUID* OutClassGuidList)
{
    PCWSTR ClassGuidName;
    PCWSTR ClassName;
    DWORD RequiredSize;

    ClassGuidName = pSetupGetVersionDatum(VersionNode, L"ClassGUID");
    if (ClassGuidName)
    {
        if (pSetupGuidFromString(ClassGuidName, OutClassGuidList))
            return FALSE;

        return TRUE;
    }

    ClassName = pSetupGetVersionDatum(VersionNode, L"Class");
    if (!ClassName)
        return FALSE;

    if (!SetupDiClassGuidsFromNameW(ClassName, OutClassGuidList, 1, &RequiredSize))
        return FALSE;

    if (!RequiredSize)
        return FALSE;

    return TRUE;
}

#endif

/***********************************************************************
 *            SetupOpenInfFileA   (SETUPAPI.@)
 */
HINF WINAPI SetupOpenInfFileA( PCSTR name, PCSTR class, DWORD style, UINT *error )
#if !NT_API
{
    UNICODE_STRING nameW, classW;
    HINF ret = INVALID_HANDLE_VALUE;

    classW.Buffer = NULL;
    if (class && !RtlCreateUnicodeStringFromAsciiz( &classW, class ))
    {
        SetLastError( ERROR_NOT_ENOUGH_MEMORY );
        return ret;
    }
    if (RtlCreateUnicodeStringFromAsciiz( &nameW, name ))
    {
        ret = SetupOpenInfFileW( nameW.Buffer, classW.Buffer, style, error );
        RtlFreeUnicodeString( &nameW );
    }
    RtlFreeUnicodeString( &classW );
    return ret;
}

static BOOL
PARSER_GetInfClassW(
    IN HINF hInf,
    OUT LPGUID ClassGuid,
    OUT PWSTR ClassName,
    IN DWORD ClassNameSize,
    OUT PDWORD RequiredSize OPTIONAL)
{
    DWORD requiredSize;
    WCHAR guidW[MAX_GUID_STRING_LEN + 1];
    BOOL ret = FALSE;

    /* Read class Guid */
    if (!SetupGetLineTextW(NULL, hInf, Version, ClassGUID, guidW, sizeof(guidW), NULL))
        goto cleanup;
    guidW[37] = '\0'; /* Replace the } by a NULL character */
    if (UuidFromStringW(&guidW[1], ClassGuid) != RPC_S_OK)
        goto cleanup;

    /* Read class name */
    ret = SetupGetLineTextW(NULL, hInf, Version, Class, ClassName, ClassNameSize, &requiredSize);
    if (ret && ClassName == NULL && ClassNameSize == 0)
    {
        if (RequiredSize)
            *RequiredSize = requiredSize;
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        ret = FALSE;
        goto cleanup;
    }
    if (!ret)
    {
        if (GetLastError() == ERROR_INSUFFICIENT_BUFFER)
        {
            if (RequiredSize)
                *RequiredSize = requiredSize;
            goto cleanup;
        }
        else if (!SetupDiClassNameFromGuidW(ClassGuid, ClassName, ClassNameSize, &requiredSize))
        {
            if (GetLastError() == ERROR_INSUFFICIENT_BUFFER)
            {
                if (RequiredSize)
                    *RequiredSize = requiredSize;
                goto cleanup;
            }
            /* Return a NULL class name */
            if (RequiredSize)
                *RequiredSize = 1;
            if (ClassNameSize < 1)
            {
                SetLastError(ERROR_INSUFFICIENT_BUFFER);
                goto cleanup;
            }
            memcpy(ClassGuid, &GUID_NULL, sizeof(GUID));
            *ClassName = UNICODE_NULL;
        }
    }

    ret = TRUE;

cleanup:
    TRACE("Returning %d\n", ret);
    return ret;
}
#else
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    ASSERT(0);
    return 0;
}
#endif

/***********************************************************************
 *            SetupOpenInfFileW   (SETUPAPI.@)
 */
#if !NT_API
HINF WINAPI SetupOpenInfFileW( PCWSTR name, PCWSTR class, DWORD style, UINT *error )
{
    struct inf_file *file = NULL;
    HANDLE handle;
    WCHAR *path, *p;
    UINT len;

    TRACE("%s %s %lx %p\n", debugstr_w(name), debugstr_w(class), style, error);

    if (style & ~(INF_STYLE_OLDNT | INF_STYLE_WIN4))
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return (HINF)INVALID_HANDLE_VALUE;
    }

    if (strchrW( name, '\\' ) || strchrW( name, '/' ))
    {
        if (!(len = GetFullPathNameW( name, 0, NULL, NULL ))) return INVALID_HANDLE_VALUE;
        if (!(path = HeapAlloc( GetProcessHeap(), 0, len * sizeof(WCHAR) )))
        {
            SetLastError( ERROR_NOT_ENOUGH_MEMORY );
            return INVALID_HANDLE_VALUE;
        }
        GetFullPathNameW( name, len, path, NULL );
        handle = CreateFileW( path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, 0 );
    }
    else  /* try Windows directory */
    {
        static const WCHAR Inf[]      = {'\\','i','n','f','\\',0};
        static const WCHAR System32[] = {'\\','s','y','s','t','e','m','3','2','\\',0};

        len = GetWindowsDirectoryW( NULL, 0 ) + strlenW(name) + 12;
        if (!(path = HeapAlloc( GetProcessHeap(), 0, len * sizeof(WCHAR) )))
        {
            SetLastError( ERROR_NOT_ENOUGH_MEMORY );
            return INVALID_HANDLE_VALUE;
        }
        GetWindowsDirectoryW( path, len );
        p = path + strlenW(path);
        strcpyW( p, Inf );
        strcatW( p, name );
        handle = CreateFileW( path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, 0 );
        if (handle == INVALID_HANDLE_VALUE)
        {
            strcpyW( p, System32 );
            strcatW( p, name );
            handle = CreateFileW( path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, 0 );
        }
    }

    if (handle != INVALID_HANDLE_VALUE)
    {
        file = parse_file( handle, error, style);
        CloseHandle( handle );
    }
    if (!file)
    {
        HeapFree( GetProcessHeap(), 0, path );
        return INVALID_HANDLE_VALUE;
    }
    TRACE( "%s -> %p\n", debugstr_w(path), file );
    file->filename = path;

    if (class)
    {
        GUID ClassGuid;
        LPWSTR ClassName = HeapAlloc(GetProcessHeap(), 0, (strlenW(class) + 1) * sizeof(WCHAR));
        if (!ClassName)
        {
            /* Not enough memory */
            SetLastError(ERROR_NOT_ENOUGH_MEMORY);
            SetupCloseInfFile((HINF)file);
            return INVALID_HANDLE_VALUE;
        }
        else if (!PARSER_GetInfClassW((HINF)file, &ClassGuid, ClassName, strlenW(class) + 1, NULL))
        {
            /* Unable to get class name in .inf file */
            HeapFree(GetProcessHeap(), 0, ClassName);
            SetLastError(ERROR_CLASS_MISMATCH);
            SetupCloseInfFile((HINF)file);
            return INVALID_HANDLE_VALUE;
        }
        else if (strcmpW(class, ClassName) != 0)
        {
            /* Provided name name is not the expected one */
            HeapFree(GetProcessHeap(), 0, ClassName);
            SetLastError(ERROR_CLASS_MISMATCH);
            SetupCloseInfFile((HINF)file);
            return INVALID_HANDLE_VALUE;
        }
        HeapFree(GetProcessHeap(), 0, ClassName);
    }

    SetLastError( 0 );
    return file;
}
#else
HINF WINAPI SetupOpenInfFileW(PCWSTR FileName, PCWSTR InfClassStr, DWORD InfStyle, UINT* OutErrorLine)
{
    WCHAR PnfFileNameBuffer[260];
    WCHAR FileNameBuffer[260];
    WIN32_FIND_DATAW FindData;
    PCWSTR PnfFileTitle;
    PWSTR InfSourcePath = NULL;
    PWSTR FilePart;
    PWCHAR EndName;
    PINF_FILE InfFile;
    UINT ErrorLine;
    DWORD Err;
    BOOL IsCacheEnabled;

    ERR("SetupOpenInfFileW: %S, %S, %X\n", FileName, InfClassStr, InfStyle);

    //_SEH2_TRY

    if (FileName == pSetupGetFileTitle(FileName))
    {
        Err = SearchForInfFile(FileName, &FindData, 3, FileNameBuffer, 260, NULL);

        if (Err == ERROR_SUCCESS)
        {
            IsCacheEnabled = TRUE;
        }
        else
        {
            ERR("SetupOpenInfFileW: Err %X\n", Err);
        }
    }
    else
    {
        Err = GetFullPathNameW(FileName, 260, FileNameBuffer, &FilePart);

        if (Err == ERROR_SUCCESS)
        {
            Err = GetLastError();
            ERR("SetupOpenInfFileW: Err %X\n", Err);
        }
        else if (Err >= 260)
        {
            ERR("SetupOpenInfFileW: Err %X\n", Err);
            ASSERT(0);
            Err = ERROR_BUFFER_OVERFLOW;
        }
        else if (pSetupFileExists(FileNameBuffer, &FindData))
        {
            ERR("SetupOpenInfFileW: Err %X\n", Err);
            InfSourcePathFromFileName(FileNameBuffer, &InfSourcePath, &IsCacheEnabled);
            Err = ERROR_SUCCESS;
        }
        else
        {
            Err = GetLastError();
            ERR("SetupOpenInfFileW: Err %X\n", Err);
        }
    }

    //_SEH2_EXCEPT
    //_SEH2_END;

    if (Err != ERROR_SUCCESS)
    {
        ERR("SetupOpenInfFileW: Err %X\n", Err);
        goto Exit;
    }

    if (InfStyle & INF_STYLE_CACHE_DISABLE)
    {
        lstrcpyW(PnfFileNameBuffer, FileNameBuffer);
        PnfFileTitle = pSetupGetFileTitle(PnfFileNameBuffer);

        EndName = wcsrchr(PnfFileTitle, '.');
        if (!EndName)
            EndName = &PnfFileNameBuffer[lstrlenW(PnfFileNameBuffer)];

        lstrcpynW(EndName, L".PNF", (260 - (EndName - PnfFileNameBuffer)));
        SetFileAttributesW(PnfFileNameBuffer, 0x80);

        DeleteFileW(PnfFileNameBuffer);
    }

    if (InfStyle & INF_STYLE_CACHE_ENABLE)
        IsCacheEnabled = TRUE;

    //_SEH2_TRY
    Err = LoadInfFile(FileNameBuffer,
                      &FindData,
                      InfStyle,
                      (IsCacheEnabled ? 2 : 0),
                      NULL,
                      InfSourcePath,
                      NULL,
                      NULL,
                      NULL,
                      &InfFile,
                      &ErrorLine,
                      NULL);
    //_SEH2_EXCEPT
    //_SEH2_END;

    if (Err != ERROR_SUCCESS)
    {
        ERR("SetupOpenInfFileW: Err %X\n", Err);
        if (OutErrorLine)
        {
            //_SEH2_TRY
            *OutErrorLine = ErrorLine;
            //_SEH2_EXCEPT
            //_SEH2_END;
        }

        goto Exit;
    }

    if (!InfClassStr)
    {
        ERR("SetupOpenInfFileW: InfClassStr is NULL. Exit\n");
        goto Exit;
    }

    Err = ERROR_CLASS_MISMATCH;

    ERR("SetupOpenInfFileW: FIXME\n");
    ASSERT(0);

Exit:

    if (InfSourcePath)
        MyFree(InfSourcePath);//pSetupFree

    SetLastError(Err);

    if (Err != ERROR_SUCCESS)
    {
        ERR("SetupOpenInfFileW: Err %X\n", Err);
        return (HINF)INVALID_HANDLE_VALUE;
    }

    ERR("SetupOpenInfFileW: ret %X for '%S'\n", InfFile, FileName);
    return InfFile;
}
#endif

/***********************************************************************
 *            SetupOpenAppendInfFileA    (SETUPAPI.@)
 */
BOOL WINAPI SetupOpenAppendInfFileA( PCSTR name, HINF parent_hinf, UINT *error )
#if !NT_API
{
    HINF child_hinf;

    if (!name) return SetupOpenAppendInfFileW( NULL, parent_hinf, error );
    child_hinf = SetupOpenInfFileA( name, NULL, INF_STYLE_WIN4, error );
    if (child_hinf == INVALID_HANDLE_VALUE) return FALSE;
    append_inf_file( parent_hinf, child_hinf );
    TRACE( "%p: appended %s (%p)\n", parent_hinf, debugstr_a(name), child_hinf );
    return TRUE;
}
#else
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    ASSERT(0);
    return 0;
}
#endif

/***********************************************************************
 *            SetupOpenAppendInfFileW    (SETUPAPI.@)
 */
#if !NT_API
BOOL WINAPI SetupOpenAppendInfFileW( PCWSTR name, HINF parent_hinf, UINT *error )
{
    HINF child_hinf;

    if (!name)
    {
        INFCONTEXT context;
        WCHAR filename[MAX_PATH];
        int idx = 1;

        if (!SetupFindFirstLineW( parent_hinf, Version, LayoutFile, &context )) return FALSE;
        while (SetupGetStringFieldW( &context, idx++, filename,
                                     sizeof(filename)/sizeof(WCHAR), NULL ))
        {
            child_hinf = SetupOpenInfFileW( filename, NULL, INF_STYLE_WIN4, error );
            if (child_hinf == INVALID_HANDLE_VALUE) return FALSE;
            append_inf_file( parent_hinf, child_hinf );
            TRACE( "%p: appended %s (%p)\n", parent_hinf, debugstr_w(filename), child_hinf );
        }
        return TRUE;
    }
    child_hinf = SetupOpenInfFileW( name, NULL, INF_STYLE_WIN4, error );
    if (child_hinf == INVALID_HANDLE_VALUE) return FALSE;
    append_inf_file( parent_hinf, child_hinf );
    TRACE( "%p: appended %s (%p)\n", parent_hinf, debugstr_w(name), child_hinf );
    return TRUE;
}
#else
BOOL WINAPI SetupOpenAppendInfFileW(PCWSTR FileName, HINF InfHandle, UINT* OutErrorLine)
{
    PINF_FILE InfFile = InfHandle;
    PINF_FILE Inf = NULL;
    PINF_SECTION InfSection;
    PINF_LINE InfLine = NULL;
    WIN32_FIND_DATAW FindData;
    PCWSTR FileTitle;
    PWSTR InfSourcePath = NULL;
    PWSTR FilePart;
    WCHAR Buffer[520];
    UINT ErrorLine = 0;
    DWORD LineNumber;
    DWORD PathLength;
    DWORD FieldNumber;
    DWORD MaxIdx;
    DWORD ix;
    DWORD Err = ERROR_SUCCESS;
    BOOL IsNotInfDirectory;
    BOOL IsCacheEnabled;

    ERR("SetupOpenAppendInfFileW: '%S', %X\n", FileName, InfFile);

    //_SEH2_TRY

    if (!BeginSynchronizedAccess(&InfFile->PrivateResource))
    {
        ERR("SetupOpenAppendInfFileW: ERROR_INVALID_HANDLE\n");
        Err = ERROR_INVALID_HANDLE;
        goto Finish;
    }

    if (InfFile->Tag != '$fnI')
    {
        ERR("SetupOpenAppendInfFileW: ERROR_INVALID_HANDLE\n");
        goto Finish;
    }

    if (InfFile->InfStyle != 2)
    {
        ERR("SetupOpenAppendInfFileW: ERROR_INVALID_PARAMETER\n");
        Err = ERROR_INVALID_PARAMETER;
        goto Finish;
    }

    if (!FileName)
    {
        for (Inf = InfFile; Inf->Next; Inf = Inf->Next)
            ;

        for (; Inf; Inf = Inf->Prev)
        {
            InfSection = InfLocateSection(Inf, L"Version", 0);
            if (!InfSection)
                continue;

            LineNumber = 0;

            if (InfLocateLine(Inf, InfSection, L"LayoutFile", &LineNumber, &InfLine))
            {
                FileName = InfGetField(Inf, InfLine, 1, 0);
                break;
            }

            InfLine = 0;
        }

        if (!FileName)
        {
            ERR("SetupOpenAppendInfFileW: ERROR_INVALID_DATA\n");
            Err = ERROR_INVALID_DATA;
            goto Finish;
        }
    }

    FieldNumber = 1;

    while (FileName)
    {
        IsNotInfDirectory = TRUE;
        IsCacheEnabled = FALSE;

        MaxIdx = 0;

        FileTitle = pSetupGetFileTitle(FileName);
        ERR("SetupOpenAppendInfFileW: FileName '%S', FileTitle '%S'\n", FileName, FileTitle);

        if (FileName == FileTitle)
        {
            if (Inf)
            {
                lstrcpynW(Buffer, Inf->VersionBlock.Filename, (INT)(pSetupGetFileTitle(Inf->VersionBlock.Filename) - Inf->VersionBlock.Filename));

                if (!lstrcmpiW(Buffer, InfDirectory))
                {
                    IsCacheEnabled = TRUE;
                    IsNotInfDirectory = FALSE;
                }

                pSetupConcatenatePaths(Buffer, FileName, 260, 0);
                MaxIdx = 1;

                if (!IsCacheEnabled)
                    InfSourcePathFromFileName(Buffer, &InfSourcePath, &IsCacheEnabled);
            }

            if (IsNotInfDirectory)
            {
                lstrcpyW(&Buffer[MaxIdx * 260], InfDirectory);
                pSetupConcatenatePaths(&Buffer[MaxIdx * 260], FileName, 260, 0);

                if (!MaxIdx)
                    IsCacheEnabled = TRUE;

                MaxIdx++;
            }
        }
        else
        {
            PathLength = GetFullPathNameW(FileName, 260, Buffer, &FilePart);
            if (!PathLength)
            {
                Err = GetLastError();
                ERR("SetupOpenAppendInfFileW: Err %X\n", Err);
                break;
            }

            if (PathLength >= 260)
            {
                ERR("SetupOpenAppendInfFileW: ERROR_BUFFER_OVERFLOW\n");
                ASSERT(0);
                Err = ERROR_BUFFER_OVERFLOW;
                break;
            }

            InfSourcePathFromFileName(Buffer, &InfSourcePath, &IsCacheEnabled);
            MaxIdx = 1;
        }

        ERR("SetupOpenAppendInfFileW: MaxIdx %X\n", MaxIdx);

        for (ix = 0; ix < MaxIdx; ix++)
        {
            if (pSetupFileExists(&Buffer[260 * ix], &FindData))
            {
                Err = LoadInfFile(&Buffer[260 * ix],
                                  &FindData,
                                  2,
                                  (IsCacheEnabled | ix) != 0 ? 2 : 0,
                                  NULL,
                                  ((IsCacheEnabled | ix) == 0 ? InfSourcePath : NULL),
                                  NULL,
                                  InfFile,
                                  InfFile->LogContext,
                                  &InfFile,
                                  &ErrorLine,
                                  NULL);

                if (Err == ERROR_SUCCESS)
                    break;
            }
            else
            {
                Err = GetLastError();
                ERR("SetupOpenAppendInfFileW: Err %X\n", Err);
            }
        }

        if (InfSourcePath)
        {
            MyFree(InfSourcePath);//pSetupFree
            InfSourcePath = NULL;
        }

        if (Err != ERROR_SUCCESS)
        {
            ERR("SetupOpenAppendInfFileW: Err %X\n", Err);
            break;
        }

        if (!InfLine)
            break;

        FieldNumber++;
        FileName = InfGetField(Inf, InfLine, FieldNumber, 0);
    }

Finish:

    if (OutErrorLine)
        *OutErrorLine = ErrorLine;

    //_SEH2_EXCEPT
    //_SEH2_END;

    if (InfFile)
        EndSynchronizedAccess(&InfFile->PrivateResource);

    SetLastError(Err);

    ERR("SetupOpenAppendInfFileW: '%S' exit (Err %X)\n", FileName, Err);
    return (Err == ERROR_SUCCESS);
}
#endif

/***********************************************************************
 *            SetupOpenMasterInf   (SETUPAPI.@)
 */
HINF WINAPI SetupOpenMasterInf( VOID )
#if !NT_API
{    static const WCHAR Layout[] = {'\\','i','n','f','\\', 'l', 'a', 'y', 'o', 'u', 't', '.', 'i', 'n', 'f', 0};
    WCHAR Buffer[MAX_PATH];

    GetWindowsDirectoryW( Buffer, MAX_PATH );
    strcatW( Buffer, Layout );
    return SetupOpenInfFileW( Buffer, NULL, INF_STYLE_WIN4, NULL);
}
#else
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    ASSERT(0);
    return 0;
}
#endif

/***********************************************************************
 *            SetupCloseInfFile   (SETUPAPI.@)
 */
void WINAPI SetupCloseInfFile( HINF hinf )
#if !NT_API
{    struct inf_file *file = hinf;

    if (!hinf || (hinf == INVALID_HANDLE_VALUE)) return;

    free_inf_file( file );
}
#else
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    ASSERT(0);
}
#endif

/***********************************************************************
 *            SetupEnumInfSectionsA   (SETUPAPI.@)
 */
BOOL WINAPI SetupEnumInfSectionsA( HINF hinf, UINT index, PSTR buffer, DWORD size, DWORD *need )
#if !NT_API
{    struct inf_file *file = hinf;

    for (file = hinf; file; file = file->next)
    {
        if (index < file->nb_sections)
        {
            DWORD len = WideCharToMultiByte( CP_ACP, 0, file->sections[index]->name, -1,
                                             NULL, 0, NULL, NULL );
            if (need) *need = len;
            if (!buffer)
            {
                if (!size) return TRUE;
                SetLastError( ERROR_INVALID_USER_BUFFER );
                return FALSE;
            }
            if (len > size)
            {
                SetLastError( ERROR_INSUFFICIENT_BUFFER );
                return FALSE;
            }
            WideCharToMultiByte( CP_ACP, 0, file->sections[index]->name, -1, buffer, size, NULL, NULL );
            return TRUE;
        }
        index -= file->nb_sections;
    }
    SetLastError( ERROR_NO_MORE_ITEMS );
    return FALSE;
}
#else
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    ASSERT(0);
    return 0;
}
#endif

/***********************************************************************
 *            SetupEnumInfSectionsW   (SETUPAPI.@)
 */
BOOL WINAPI SetupEnumInfSectionsW( HINF hinf, UINT index, PWSTR buffer, DWORD size, DWORD *need )
#if !NT_API
{    struct inf_file *file = hinf;

    for (file = hinf; file; file = file->next)
    {
        if (index < file->nb_sections)
        {
            DWORD len = strlenW( file->sections[index]->name ) + 1;
            if (need) *need = len;
            if (!buffer)
            {
                if (!size) return TRUE;
                SetLastError( ERROR_INVALID_USER_BUFFER );
                return FALSE;
            }
            if (len > size)
            {
                SetLastError( ERROR_INSUFFICIENT_BUFFER );
                return FALSE;
            }
            memcpy( buffer, file->sections[index]->name, len * sizeof(WCHAR) );
            return TRUE;
        }
        index -= file->nb_sections;
    }
    SetLastError( ERROR_NO_MORE_ITEMS );
    return FALSE;
}
#else
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    ASSERT(0);
    return 0;
}
#endif

/***********************************************************************
 *            SetupGetLineCountA   (SETUPAPI.@)
 */
LONG WINAPI SetupGetLineCountA( HINF hinf, PCSTR name )
#if !NT_API
{
    UNICODE_STRING sectionW;
    LONG ret = -1;

    if (!RtlCreateUnicodeStringFromAsciiz( &sectionW, name ))
        SetLastError( ERROR_NOT_ENOUGH_MEMORY );
    else
    {
        ret = SetupGetLineCountW( hinf, sectionW.Buffer );
        RtlFreeUnicodeString( &sectionW );
    }
    return ret;
}
#else
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    ASSERT(0);
    return 0;
}
#endif

/***********************************************************************
 *            SetupGetLineCountW   (SETUPAPI.@)
 */
#if !NT_API
LONG WINAPI SetupGetLineCountW( HINF hinf, PCWSTR section )
{
    struct inf_file *file = hinf;
    int section_index;
    LONG ret = -1;

    for (file = hinf; file; file = file->next)
    {
        if ((section_index = find_section( file, section )) == -1) continue;
        if (ret == -1) ret = 0;
        ret += file->sections[section_index]->nb_lines;
    }
    TRACE( "(%p,%s) returning %d\n", hinf, debugstr_w(section), ret );
    SetLastError( (ret == -1) ? ERROR_SECTION_NOT_FOUND : 0 );
    return ret;
}
#else
LONG WINAPI SetupGetLineCountW(HINF InfHandle, PCWSTR Section)
{
    PINF_FILE InfFile = InfHandle;
    PINF_FILE Inf;
    PINF_SECTION InfSection;
    LONG LinesInSection;
    LONG LineCount;
    DWORD Err = ERROR_SUCCESS;

    if (!BeginSynchronizedAccess(&InfFile->PrivateResource))
    {
        ERR("SetupGetLineCountW: ERROR_INVALID_HANDLE\n");
        Err = ERROR_INVALID_HANDLE;
    }

    if (Err != ERROR_SUCCESS)
    {
        SetLastError(Err);
        return -1;
    }

    LineCount = -1;

    for (Inf = InfFile; Inf; Inf = Inf->Next)
    {
        InfSection = InfLocateSection(Inf, Section, NULL);
        if (InfSection)
        {
            LinesInSection = InfSection->LinesInSection;

            if (LineCount == -1)
                LineCount = LinesInSection;
            else
                LineCount += LinesInSection;
        }
    }

    EndSynchronizedAccess(&InfFile->PrivateResource);

    if (LineCount == -1)
        SetLastError(ERROR_SECTION_NOT_FOUND);
    else
        SetLastError(ERROR_SUCCESS);

    //ERR("SetupGetLineCountW: %X '%S' ret %d\n", InfHandle, Section, LineCount);

    return LineCount;
}
#endif

/***********************************************************************
 *            SetupGetLineByIndexA   (SETUPAPI.@)
 */
BOOL WINAPI SetupGetLineByIndexA( HINF hinf, PCSTR section, DWORD index, INFCONTEXT *context )
#if !NT_API
{
    UNICODE_STRING sectionW;
    BOOL ret = FALSE;

    if (!RtlCreateUnicodeStringFromAsciiz( &sectionW, section ))
        SetLastError( ERROR_NOT_ENOUGH_MEMORY );
    else
    {
        ret = SetupGetLineByIndexW( hinf, sectionW.Buffer, index, context );
        RtlFreeUnicodeString( &sectionW );
    }
    return ret;
}
#else
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    ASSERT(0);
    return 0;
}
#endif

/***********************************************************************
 *            SetupGetLineByIndexW   (SETUPAPI.@)
 */
#if !NT_API
BOOL WINAPI SetupGetLineByIndexW( HINF hinf, PCWSTR section, DWORD index, INFCONTEXT *context )
{
    struct inf_file *file = hinf;
    int section_index;

    for (file = hinf; file; file = file->next)
    {
        if ((section_index = find_section( file, section )) == -1) continue;
        if (index < file->sections[section_index]->nb_lines)
        {
            context->Inf        = hinf;
            context->CurrentInf = file;
            context->Section    = section_index;
            context->Line       = index;
            SetLastError( 0 );
            TRACE( "(%p,%s): returning %d/%d\n",
                   hinf, debugstr_w(section), section_index, index );
            return TRUE;
        }
        index -= file->sections[section_index]->nb_lines;
    }
    TRACE( "(%p,%s) not found\n", hinf, debugstr_w(section) );
    SetLastError( ERROR_LINE_NOT_FOUND );
    return FALSE;
}
#else
BOOL WINAPI SetupGetLineByIndexW(HINF InfHandle, PCWSTR Section, DWORD Index, PINFCONTEXT Context)
{
    PINF_FILE InfFile = InfHandle;
    PINF_LINE InfLine;
    PINF_SECTION InfSection;
    DWORD SectionNumber;
    DWORD CurLineNumberUB;
    DWORD LineNumber;
    PINF_FILE Inf;
    DWORD Err = ERROR_SUCCESS;

    //_SEH2_TRY
    if (!BeginSynchronizedAccess(&InfFile->PrivateResource))
    {
        ERR("SetupGetLineByIndexW: ERROR_INVALID_HANDLE\n");
        Err = ERROR_INVALID_HANDLE;
    }
    //_SEH2_EXCEPT
    //_SEH2_END;

    if (Err != ERROR_SUCCESS)
    {
        SetLastError(Err);
        return FALSE;
    }

    CurLineNumberUB = 0;

    //_SEH2_TRY

    for (Inf = InfFile; ; Inf = Inf->Next)
    {
        if (!Inf)
            break;

        InfSection = InfLocateSection(Inf, Section, &SectionNumber);
        if (!InfSection)
            continue;

        ASSERT(Index >= CurLineNumberUB);
        LineNumber = (Index - CurLineNumberUB);

        if (InfLocateLine(Inf, InfSection, NULL, &LineNumber, &InfLine))
            break;

        CurLineNumberUB += InfSection->LinesInSection;
    }

    //_SEH2_EXCEPT
    //_SEH2_END;

    EndSynchronizedAccess(&InfFile->PrivateResource);

    if (Err != ERROR_SUCCESS)
    {
        SetLastError(Err);
        return FALSE;
    }

    if (!Inf)
    {
        Err = ERROR_LINE_NOT_FOUND;
        goto Exit;
    }

    //_SEH2_TRY
    Context->Inf = InfFile;
    Context->CurrentInf = Inf;
    Context->Section = SectionNumber;
    Context->Line = LineNumber;
    //_SEH2_EXCEPT
    //_SEH2_END;

Exit:

    SetLastError(Err);
    return (Err == ERROR_SUCCESS);
}
#endif

/***********************************************************************
 *            SetupFindFirstLineA   (SETUPAPI.@)
 */
BOOL WINAPI SetupFindFirstLineA( HINF hinf, PCSTR section, PCSTR key, INFCONTEXT *context )
#if !NT_API
{
    UNICODE_STRING sectionW, keyW;
    BOOL ret = FALSE;

    if (!RtlCreateUnicodeStringFromAsciiz( &sectionW, section ))
    {
        SetLastError( ERROR_NOT_ENOUGH_MEMORY );
        return FALSE;
    }

    if (!key) ret = SetupFindFirstLineW( hinf, sectionW.Buffer, NULL, context );
    else
    {
        if (RtlCreateUnicodeStringFromAsciiz( &keyW, key ))
        {
            ret = SetupFindFirstLineW( hinf, sectionW.Buffer, keyW.Buffer, context );
            RtlFreeUnicodeString( &keyW );
        }
        else SetLastError( ERROR_NOT_ENOUGH_MEMORY );
    }
    RtlFreeUnicodeString( &sectionW );
    return ret;
}
#else
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    ASSERT(0);
    return 0;
}
#endif

/***********************************************************************
 *            SetupFindFirstLineW   (SETUPAPI.@)
 */
#if !NT_API
BOOL WINAPI SetupFindFirstLineW( HINF hinf, PCWSTR section, PCWSTR key, INFCONTEXT *context )
{
    struct inf_file *file;
    int section_index;

    for (file = hinf; file; file = file->next)
    {
        if ((section_index = find_section( file, section )) == -1) continue;
        if (key)
        {
            INFCONTEXT ctx;
            ctx.Inf        = hinf;
            ctx.CurrentInf = file;
            ctx.Section    = section_index;
            ctx.Line       = -1;
            return SetupFindNextMatchLineW( &ctx, key, context );
        }
        if (file->sections[section_index]->nb_lines)
        {
            context->Inf        = hinf;
            context->CurrentInf = file;
            context->Section    = section_index;
            context->Line       = 0;
            SetLastError( 0 );
            TRACE( "(%p,%s,%s): returning %d/0\n",
                   hinf, debugstr_w(section), debugstr_w(key), section_index );
            return TRUE;
        }
    }
    TRACE( "(%p,%s,%s): not found\n", hinf, debugstr_w(section), debugstr_w(key) );
    SetLastError( ERROR_LINE_NOT_FOUND );
    return FALSE;
}
#else
BOOL WINAPI SetupFindFirstLineW(HINF InfHandle, PCWSTR Section, PCWSTR Key, PINFCONTEXT InfContext)
{
    PINF_FILE InfFile = InfHandle;
    PINF_FILE Inf;
    PINF_SECTION InfSection;
    PINF_LINE InfLine;
    DWORD Err = ERROR_SUCCESS;
    DWORD SectionNumber;
    DWORD LineNumber;

    //_SEH2_TRY
    if (!BeginSynchronizedAccess(&InfFile->PrivateResource))
    {
        ERR( "SetupFindFirstLineW: ERROR_INVALID_HANDLE\n");
        Err = ERROR_INVALID_HANDLE;
    }
    //_SEH2_EXCEPT
    //_SEH2_END;

    if (Err != ERROR_SUCCESS)
    {
        ERR( "SetupFindFirstLineW: Err %X\n", Err);
        SetLastError(Err);
        return FALSE;
    }

    //_SEH2_TRY

    for (Inf = InfFile; Inf; Inf = Inf->Next)
    {
        InfSection = InfLocateSection(Inf, Section, &SectionNumber);
        if (!InfSection)
            continue;

        LineNumber = 0;
        if (InfLocateLine(Inf, InfSection, Key, &LineNumber, &InfLine))
            break;
    }

    //_SEH2_EXCEPT
    //_SEH2_END;

    EndSynchronizedAccess(&InfFile->PrivateResource);

    if (Inf)
    {
        ASSERT(Key || !LineNumber);

        //_SEH2_TRY
        InfContext->Inf = InfFile;
        InfContext->CurrentInf = Inf;
        InfContext->Section = SectionNumber;
        InfContext->Line = LineNumber;
        //_SEH2_EXCEPT
        //_SEH2_END;
    }
    else
    {
        TRACE( "SetupFindFirstLineW: ERROR_LINE_NOT_FOUND for InfFile %X, Section '%S', Key '%S'\n", InfFile, Section, Key);
        Err = ERROR_LINE_NOT_FOUND;
    }

    SetLastError(Err);
    return (Err == ERROR_SUCCESS);
}
#endif

/***********************************************************************
 *            SetupFindNextLine   (SETUPAPI.@)
 */
#if !NT_API
BOOL WINAPI SetupFindNextLine( PINFCONTEXT context_in, PINFCONTEXT context_out )
{
    struct inf_file *file = context_in->CurrentInf;
    struct section *section;

    if (context_in->Section >= file->nb_sections) goto error;

    section = file->sections[context_in->Section];
    if (context_in->Line+1 < section->nb_lines)
    {
        if (context_out != context_in) *context_out = *context_in;
        context_out->Line++;
        SetLastError( 0 );
        return TRUE;
    }

    /* now search the appended files */

    for (file = file->next; file; file = file->next)
    {
        int section_index = find_section( file, section->name );
        if (section_index == -1) continue;
        if (file->sections[section_index]->nb_lines)
        {
            context_out->Inf        = context_in->Inf;
            context_out->CurrentInf = file;
            context_out->Section    = section_index;
            context_out->Line       = 0;
            SetLastError( 0 );
            return TRUE;
        }
    }
 error:
    SetLastError( ERROR_LINE_NOT_FOUND );
    return FALSE;
}
#else
BOOL WINAPI SetupFindNextLine(PINFCONTEXT ContextIn, PINFCONTEXT ContextOut)
{
    return SetupFindNextMatchLine(ContextIn, NULL, ContextOut);
}
#endif

/***********************************************************************
 *            SetupFindNextMatchLineA   (SETUPAPI.@)
 */
BOOL WINAPI SetupFindNextMatchLineA( PINFCONTEXT context_in, PCSTR key,
                                     PINFCONTEXT context_out )
#if !NT_API
{
    UNICODE_STRING keyW;
    BOOL ret = FALSE;

    if (!key) return SetupFindNextLine( context_in, context_out );

    if (!RtlCreateUnicodeStringFromAsciiz( &keyW, key ))
        SetLastError( ERROR_NOT_ENOUGH_MEMORY );
    else
    {
        ret = SetupFindNextMatchLineW( context_in, keyW.Buffer, context_out );
        RtlFreeUnicodeString( &keyW );
    }
    return ret;
}
#else
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    ASSERT(0);
    return 0;
}
#endif

/***********************************************************************
 *            SetupFindNextMatchLineW   (SETUPAPI.@)
 */
#if !NT_API
BOOL WINAPI SetupFindNextMatchLineW( PINFCONTEXT context_in, PCWSTR key,
                                     PINFCONTEXT context_out )
{
    struct inf_file *file = context_in->CurrentInf;
    struct section *section;
    struct line *line;
    unsigned int i;

    if (!key) return SetupFindNextLine( context_in, context_out );

    if (context_in->Section >= file->nb_sections) goto error;

    section = file->sections[context_in->Section];

    for (i = context_in->Line+1, line = &section->lines[i]; i < section->nb_lines; i++, line++)
    {
        if (line->key_field == -1) continue;
        if (!strcmpiW( key, file->fields[line->key_field].text ))
        {
            if (context_out != context_in) *context_out = *context_in;
            context_out->Line = i;
            SetLastError( 0 );
            TRACE( "(%p,%s,%s): returning %d\n",
                   file, debugstr_w(section->name), debugstr_w(key), i );
            return TRUE;
        }
    }

    /* now search the appended files */

    for (file = file->next; file; file = file->next)
    {
        int section_index = find_section( file, section->name );
        if (section_index == -1) continue;
        section = file->sections[section_index];
        for (i = 0, line = section->lines; i < section->nb_lines; i++, line++)
        {
            if (line->key_field == -1) continue;
            if (!strcmpiW( key, file->fields[line->key_field].text ))
            {
                context_out->Inf        = context_in->Inf;
                context_out->CurrentInf = file;
                context_out->Section    = section_index;
                context_out->Line       = i;
                SetLastError( 0 );
                TRACE( "(%p,%s,%s): returning %d/%d\n",
                       file, debugstr_w(section->name), debugstr_w(key), section_index, i );
                return TRUE;
            }
        }
    }
    TRACE( "(%p,%s,%s): not found\n",
           context_in->CurrentInf, debugstr_w(section->name), debugstr_w(key) );
 error:
    SetLastError( ERROR_LINE_NOT_FOUND );
    return FALSE;
}
#else
BOOL WINAPI SetupFindNextMatchLineW(PINFCONTEXT ContextIn, PCWSTR Key, PINFCONTEXT ContextOut)
{
    PINF_FILE InfFile = ContextIn->Inf;
    PINF_FILE Inf;
    PINF_SECTION InfSection;
    PINF_LINE InfLine;
    LPCWSTR SectionName;
    DWORD SectionNumber;
    DWORD LineNumber;
    DWORD Err = ERROR_SUCCESS;

    //_SEH2_TRY
    if (!BeginSynchronizedAccess(&InfFile->PrivateResource))
    {
        ERR( "SetupFindNextMatchLineW: ERROR_INVALID_HANDLE\n");
        Err = ERROR_INVALID_HANDLE;
    }
    //_SEH2_EXCEPT
    //_SEH2_END;

    if (Err != ERROR_SUCCESS)
    {
        //ERR( "SetupFindNextMatchLineW: Err %X\n", Err);
        SetLastError(Err);
        return FALSE;
    }

    //_SEH2_TRY

    Inf = ContextIn->CurrentInf;
    SectionNumber = ContextIn->Section;
    InfSection = &Inf->SectionBlock[SectionNumber];

    SectionName = _pSpUtilsStringTableStringFromId(Inf->StringTable, InfSection->Id);
    ASSERT(SectionName);

    LineNumber = (ContextIn->Line + 1);
    do
    {
        if (InfSection && InfLocateLine(Inf, InfSection, Key, &LineNumber, &InfLine))
            break;

        Inf = Inf->Next;
        if (!Inf)
            break;

        InfSection = InfLocateSection(Inf, SectionName, &SectionNumber);
        LineNumber = 0;
    }
    while (Inf);

    //_SEH2_EXCEPT
    //_SEH2_END;

    EndSynchronizedAccess(&InfFile->PrivateResource);

    if (Err != ERROR_SUCCESS)
    {
        ERR( "SetupFindNextMatchLineW: Err %X\n", Err);
        SetLastError(Err);
        return FALSE;
    }

    if (Inf)
    {
        //_SEH2_TRY
        ContextOut->Inf = InfFile;
        ContextOut->CurrentInf = Inf;
        ContextOut->Section = SectionNumber;
        ContextOut->Line = LineNumber;
        //_SEH2_EXCEPT
        //_SEH2_END;
    }
    else
    {
        Err = ERROR_LINE_NOT_FOUND;
    }

    SetLastError(Err);
    return (Err == ERROR_SUCCESS);
}
#endif

/***********************************************************************
 *		SetupGetLineTextW    (SETUPAPI.@)
 */
BOOL WINAPI SetupGetLineTextW( PINFCONTEXT context, HINF hinf, PCWSTR section_name,
                               PCWSTR key_name, PWSTR buffer, DWORD size, PDWORD required )
#if !NT_API
{    struct inf_file *file;
    struct line *line;
    struct field *field;
    int i;
    DWORD total = 0;

    if (!context)
    {
        INFCONTEXT new_context;
        if (!SetupFindFirstLineW( hinf, section_name, key_name, &new_context )) return FALSE;
        file = new_context.CurrentInf;
        line = get_line( file, new_context.Section, new_context.Line );
    }
    else
    {
        file = context->CurrentInf;
        if (!(line = get_line( file, context->Section, context->Line )))
        {
            SetLastError( ERROR_LINE_NOT_FOUND );
            return FALSE;
        }
    }

    for (i = 0, field = &file->fields[line->first_field]; i < line->nb_fields; i++, field++)
        total += PARSER_string_substW( file, field->text, NULL, 0 ) + 1;

    if (required) *required = total;
    if (buffer)
    {
        if (total > size)
        {
            SetLastError( ERROR_INSUFFICIENT_BUFFER );
            return FALSE;
        }
        for (i = 0, field = &file->fields[line->first_field]; i < line->nb_fields; i++, field++)
        {
            unsigned int len = PARSER_string_substW( file, field->text, buffer, size );
            if (i+1 < line->nb_fields) buffer[len] = ',';
            buffer += len + 1;
        }
    }
    return TRUE;
}
#else
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    ASSERT(0);
    return 0;
}
#endif

/***********************************************************************
 *		SetupGetLineTextA    (SETUPAPI.@)
 */
BOOL WINAPI SetupGetLineTextA( PINFCONTEXT context, HINF hinf, PCSTR section_name,
                               PCSTR key_name, PSTR buffer, DWORD size, PDWORD required )
#if !NT_API
{    struct inf_file *file;
    struct line *line;
    struct field *field;
    int i;
    DWORD total = 0;

    if (!context)
    {
        INFCONTEXT new_context;
        if (!SetupFindFirstLineA( hinf, section_name, key_name, &new_context )) return FALSE;
        file = new_context.CurrentInf;
        line = get_line( file, new_context.Section, new_context.Line );
    }
    else
    {
        file = context->CurrentInf;
        if (!(line = get_line( file, context->Section, context->Line )))
        {
            SetLastError( ERROR_LINE_NOT_FOUND );
            return FALSE;
        }
    }

    for (i = 0, field = &file->fields[line->first_field]; i < line->nb_fields; i++, field++)
        total += PARSER_string_substA( file, field->text, NULL, 0 ) + 1;

    if (required) *required = total;
    if (buffer)
    {
        if (total > size)
        {
            SetLastError( ERROR_INSUFFICIENT_BUFFER );
            return FALSE;
        }
        for (i = 0, field = &file->fields[line->first_field]; i < line->nb_fields; i++, field++)
        {
            unsigned int len = PARSER_string_substA( file, field->text, buffer, size );
            if (i+1 < line->nb_fields) buffer[len] = ',';
            buffer += len + 1;
        }
    }
    return TRUE;
}
#else
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    ASSERT(0);
    return 0;
}
#endif

/***********************************************************************
 *		SetupGetFieldCount    (SETUPAPI.@)
 */
#if !NT_API
DWORD WINAPI SetupGetFieldCount( PINFCONTEXT context )
{
    struct inf_file *file = context->CurrentInf;
    struct line *line = get_line( file, context->Section, context->Line );

    if (!line) return 0;
    return line->nb_fields;
}
#else
DWORD WINAPI SetupGetFieldCount(PINFCONTEXT Context)
{
    PINF_FILE InfFile = Context->Inf;
    PINF_LINE InfLine;
    DWORD Count = 0;
    DWORD Err = ERROR_SUCCESS;

    if (!BeginSynchronizedAccess(&InfFile->PrivateResource))
    {
        ERR( "SetupGetFieldCount: ERROR_INVALID_PARAMETER\n");
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }

    InfLine = InfLineFromContext(Context);
    if (!InfLine)
    {
        ERR( "SetupGetFieldCount: ERROR_INVALID_PARAMETER\n");
        Err = ERROR_INVALID_PARAMETER;
        goto Finish;
    }

    if (InfLine->Flags & 1)
        Count = (InfLine->NumberOfValues - 2);
    else if (InfLine->Flags & 2)
        Count = 1;
    else
        Count = InfLine->NumberOfValues;

Finish:

    EndSynchronizedAccess(&InfFile->PrivateResource);
    SetLastError(Err);

    return Count;
}
#endif

/***********************************************************************
 *		SetupGetStringFieldA    (SETUPAPI.@)
 */
BOOL WINAPI SetupGetStringFieldA( PINFCONTEXT context, DWORD index, PSTR buffer,
                                  DWORD size, PDWORD required )
#if !NT_API
{    struct inf_file *file = context->CurrentInf;
    struct field *field = get_field( file, context->Section, context->Line, index );
    unsigned int len;

    SetLastError(0);
    if (!field) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    len = PARSER_string_substA( file, field->text, NULL, 0 );
    if (required) *required = len + 1;
    if (buffer)
    {
        if (size <= len)
        {
            SetLastError( ERROR_INSUFFICIENT_BUFFER );
            return FALSE;
        }
        PARSER_string_substA( file, field->text, buffer, size );

        TRACE( "context %p/%p/%d/%d index %d returning %s\n",
               context->Inf, context->CurrentInf, context->Section, context->Line,
               index, debugstr_a(buffer) );
    }
    return TRUE;
}
#else
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    ASSERT(0);
    return 0;
}
#endif

/***********************************************************************
 *		SetupGetStringFieldW    (SETUPAPI.@)
 */
BOOL WINAPI SetupGetStringFieldW( PINFCONTEXT context, DWORD index, PWSTR buffer,
                                  DWORD size, PDWORD required )
#if !NT_API
{    struct inf_file *file = context->CurrentInf;
    struct field *field = get_field( file, context->Section, context->Line, index );
    unsigned int len;

    SetLastError(0);
    if (!field) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    len = PARSER_string_substW( file, field->text, NULL, 0 );
    if (required) *required = len + 1;
    if (buffer)
    {
        if (size <= len)
        {
            SetLastError( ERROR_INSUFFICIENT_BUFFER );
            return FALSE;
        }
        PARSER_string_substW( file, field->text, buffer, size );

        TRACE( "context %p/%p/%d/%d index %d returning %s\n",
               context->Inf, context->CurrentInf, context->Section, context->Line,
               index, debugstr_w(buffer) );
    }
    return TRUE;
}
#else
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    ASSERT(0);
    return 0;
}
#endif

/***********************************************************************
 *		SetupGetIntField    (SETUPAPI.@)
 */
#if !NT_API
BOOL WINAPI SetupGetIntField( PINFCONTEXT context, DWORD index, PINT result )
{
    char localbuff[20];
    char *end, *buffer = localbuff;
    DWORD required;
    INT res;
    BOOL ret;

    if (!(ret = SetupGetStringFieldA( context, index, localbuff, sizeof(localbuff), &required )))
    {
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER) return FALSE;
        if (!(buffer = HeapAlloc( GetProcessHeap(), 0, required ))) return FALSE;
        if (!(ret = SetupGetStringFieldA( context, index, buffer, required, NULL ))) goto done;
    }
    /* The call to SetupGetStringFieldA succeeded. If buffer is empty we have an optional field */
    if (!*buffer) *result = 0;
    else
    {
        res = strtol( buffer, &end, 0 );
        if (end != buffer && !*end) *result = res;
        else
        {
            SetLastError( ERROR_INVALID_DATA );
            ret = FALSE;
        }
    }

 done:
    if (buffer != localbuff) HeapFree( GetProcessHeap(), 0, buffer );
    return ret;
}
#else
BOOL WINAPI SetupGetIntField(PINFCONTEXT Context, DWORD FieldNumber, INT* OutValue)
{
    PCWSTR IntFieldString = pSetupGetField(Context, FieldNumber);

  #if 0
    if (IntFieldString)
        ERR("SetupGetIntField: '%S'\n", IntFieldString);
    else
        ERR("SetupGetIntField: 'IntFieldString is NULL\n");
  #endif

    return pAToI((PWCHAR)IntFieldString, OutValue);
}
#endif

/***********************************************************************
 *		SetupGetBinaryField    (SETUPAPI.@)
 */
BOOL WINAPI SetupGetBinaryField( PINFCONTEXT context, DWORD index, BYTE *buffer,
                                 DWORD size, LPDWORD required )
#if !NT_API
{    struct inf_file *file = context->CurrentInf;
    struct line *line = get_line( file, context->Section, context->Line );
    struct field *field;
    int i;

    if (!line)
    {
        SetLastError( ERROR_LINE_NOT_FOUND );
        return FALSE;
    }
    if (!index || index > line->nb_fields)
    {
        SetLastError( ERROR_INVALID_PARAMETER );
        return FALSE;
    }
    index--;  /* fields start at 0 */
    if (required) *required = line->nb_fields - index;
    if (!buffer) return TRUE;
    if (size < line->nb_fields - index)
    {
        SetLastError( ERROR_INSUFFICIENT_BUFFER );
        return FALSE;
    }
    field = &file->fields[line->first_field + index];
    for (i = index; i < line->nb_fields; i++, field++)
    {
        const WCHAR *p;
        DWORD value = 0;
        for (p = field->text; *p && isxdigitW(*p); p++)
        {
            if ((value <<= 4) > 255)
            {
                SetLastError( ERROR_INVALID_DATA );
                return FALSE;
            }
            if (*p <= '9') value |= (*p - '0');
            else value |= (tolowerW(*p) - 'a' + 10);
        }
        buffer[i - index] = value;
    }
    if (TRACE_ON(setupapi))
    {
        TRACE( "%p/%p/%d/%d index %d returning:\n",
               context->Inf, context->CurrentInf, context->Section, context->Line, index );
        for (i = index; i < line->nb_fields; i++) TRACE( " %02x\n", buffer[i - index] );
    }
    return TRUE;
}
#else
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    ASSERT(0);
    return 0;
}
#endif

/***********************************************************************
 *		SetupGetMultiSzFieldA    (SETUPAPI.@)
 */
BOOL WINAPI SetupGetMultiSzFieldA( PINFCONTEXT context, DWORD index, PSTR buffer,
                                   DWORD size, LPDWORD required )
#if !NT_API
{    struct inf_file *file = context->CurrentInf;
    struct line *line = get_line( file, context->Section, context->Line );
    struct field *field;
    unsigned int len;
    int i;
    DWORD total = 1;

    if (!line)
    {
        SetLastError( ERROR_LINE_NOT_FOUND );
        return FALSE;
    }
    if (!index || index > line->nb_fields)
    {
        SetLastError( ERROR_INVALID_PARAMETER );
        return FALSE;
    }
    index--;  /* fields start at 0 */
    field = &file->fields[line->first_field + index];
    for (i = index; i < line->nb_fields; i++, field++)
    {
        if (!(len = PARSER_string_substA( file, field->text, NULL, 0 ))) break;
        total += len + 1;
    }

    if (required) *required = total;
    if (!buffer) return TRUE;
    if (total > size)
    {
        SetLastError( ERROR_INSUFFICIENT_BUFFER );
        return FALSE;
    }
    field = &file->fields[line->first_field + index];
    for (i = index; i < line->nb_fields; i++, field++)
    {
        if (!(len = PARSER_string_substA( file, field->text, buffer, size ))) break;
        buffer += len + 1;
    }
    *buffer = 0;  /* add final null */
    return TRUE;
}
#else
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    ASSERT(0);
    return 0;
}
#endif

/***********************************************************************
 *		SetupGetMultiSzFieldW    (SETUPAPI.@)
 */
BOOL WINAPI SetupGetMultiSzFieldW( PINFCONTEXT context, DWORD index, PWSTR buffer,
                                   DWORD size, LPDWORD required )
#if !NT_API
{    struct inf_file *file = context->CurrentInf;
    struct line *line = get_line( file, context->Section, context->Line );
    struct field *field;
    unsigned int len;
    int i;
    DWORD total = 1;

    if (!line)
    {
        SetLastError( ERROR_LINE_NOT_FOUND );
        return FALSE;
    }
    if (!index || index > line->nb_fields)
    {
        SetLastError( ERROR_INVALID_PARAMETER );
        return FALSE;
    }
    index--;  /* fields start at 0 */
    field = &file->fields[line->first_field + index];
    for (i = index; i < line->nb_fields; i++, field++)
    {
        if (!(len = PARSER_string_substW( file, field->text, NULL, 0 ))) break;
        total += len + 1;
    }

    if (required) *required = total;
    if (!buffer) return TRUE;
    if (total > size)
    {
        SetLastError( ERROR_INSUFFICIENT_BUFFER );
        return FALSE;
    }
    field = &file->fields[line->first_field + index];
    for (i = index; i < line->nb_fields; i++, field++)
    {
        if (!(len = PARSER_string_substW( file, field->text, buffer, size ))) break;
        buffer += len + 1;
    }
    *buffer = 0;  /* add final null */
    return TRUE;
}
#else
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    ASSERT(0);
    return 0;
}
#endif

/***********************************************************************
 *      pSetupGetField    (SETUPAPI.@)
 */
#if !NT_API
LPCWSTR WINAPI pSetupGetField( PINFCONTEXT context, DWORD index )
{
    struct inf_file *file = context->CurrentInf;
    struct field *field = get_field( file, context->Section, context->Line, index );

    if (!field)
    {
        SetLastError( ERROR_INVALID_PARAMETER );
        return NULL;
    }
    return field->text;
}
#else
PCWSTR WINAPI pSetupGetField(PINFCONTEXT Context, DWORD FieldNumber)
{
    PINF_FILE InfFile = Context->Inf;
    PINF_LINE InfLine;
    PWCHAR Field = NULL;
    DWORD Err = ERROR_SUCCESS;

    if (!BeginSynchronizedAccess(&InfFile->PrivateResource))
    {
        ERR("pSetupGetField: ERROR_INVALID_HANDLE\n");
        Err = ERROR_INVALID_HANDLE;
        goto Exit;
    }

    InfLine = InfLineFromContext(Context);
    if (!InfLine)
    {
        ERR("pSetupGetField: ERROR_INVALID_PARAMETER\n");
        Err = ERROR_INVALID_PARAMETER;
    }

    Field = InfGetField(Context->CurrentInf, InfLine, FieldNumber, NULL);
    if (!Field)
    {
        ERR("pSetupGetField: ERROR_INVALID_PARAMETER\n");
        Err = ERROR_INVALID_PARAMETER;
    }

    EndSynchronizedAccess(&InfFile->PrivateResource);

Exit:

    SetLastError(Err);
    return Field;
}
#endif

/***********************************************************************
 *		SetupGetInfFileListW    (SETUPAPI.@)
 */
BOOL WINAPI
SetupGetInfFileListW(
    IN PCWSTR DirectoryPath OPTIONAL,
    IN DWORD InfStyle,
    IN OUT PWSTR ReturnBuffer OPTIONAL,
    IN DWORD ReturnBufferSize OPTIONAL,
    OUT PDWORD RequiredSize OPTIONAL)
#if !NT_API
{    HANDLE hSearch;
    LPWSTR pFullFileName = NULL;
    LPWSTR pFileName; /* Pointer into pFullFileName buffer */
    LPWSTR pBuffer = ReturnBuffer;
    WIN32_FIND_DATAW wfdFileInfo;
    size_t len;
    DWORD requiredSize = 0;
    BOOL ret = FALSE;

    TRACE("%s %lx %p %ld %p\n", debugstr_w(DirectoryPath), InfStyle,
        ReturnBuffer, ReturnBufferSize, RequiredSize);

    if (InfStyle & ~(INF_STYLE_OLDNT | INF_STYLE_WIN4))
    {
        TRACE("Unknown flags: 0x%08lx\n", InfStyle & ~(INF_STYLE_OLDNT  | INF_STYLE_WIN4));
        SetLastError(ERROR_INVALID_PARAMETER);
        goto cleanup;
    }
    else if (ReturnBufferSize == 0 && ReturnBuffer != NULL)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto cleanup;
    }
    else if (ReturnBufferSize > 0 && ReturnBuffer == NULL)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto cleanup;
    }

    /* Allocate memory for file filter */
    if (DirectoryPath != NULL)
        /* "DirectoryPath\" form */
        len = strlenW(DirectoryPath) + 1 + 1;
    else
        /* "%SYSTEMROOT%\Inf\" form */
        len = MAX_PATH + 1 + strlenW(InfDirectory) + 1;
    len += MAX_PATH; /* To contain file name or "*.inf" string */
    pFullFileName = MyMalloc(len * sizeof(WCHAR));
    if (pFullFileName == NULL)
    {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        goto cleanup;
    }

    /* Fill file filter buffer */
    if (DirectoryPath)
    {
        strcpyW(pFullFileName, DirectoryPath);
        if (*pFullFileName && pFullFileName[strlenW(pFullFileName) - 1] != '\\')
            strcatW(pFullFileName, BackSlash);
    }
    else
    {
        len = GetSystemWindowsDirectoryW(pFullFileName, MAX_PATH);
        if (len == 0 || len > MAX_PATH)
            goto cleanup;
        if (pFullFileName[strlenW(pFullFileName) - 1] != '\\')
            strcatW(pFullFileName, BackSlash);
        strcatW(pFullFileName, InfDirectory);
    }
    pFileName = &pFullFileName[strlenW(pFullFileName)];

    /* Search for the first file */
    strcpyW(pFileName, InfFileSpecification);
    hSearch = FindFirstFileW(pFullFileName, &wfdFileInfo);
    if (hSearch == INVALID_HANDLE_VALUE)
    {
        TRACE("No file returned by %s\n", debugstr_w(pFullFileName));
        goto cleanup;
    }

    do
    {
        HINF hInf;

        strcpyW(pFileName, wfdFileInfo.cFileName);
        hInf = SetupOpenInfFileW(
            pFullFileName,
            NULL, /* Inf class */
            InfStyle,
            NULL /* Error line */);
        if (hInf == INVALID_HANDLE_VALUE)
        {
            if (GetLastError() == ERROR_CLASS_MISMATCH)
            {
                /* InfStyle was not correct. Skip this file */
                continue;
            }
            TRACE("Invalid .inf file %s\n", debugstr_w(pFullFileName));
            continue;
        }

        len = strlenW(wfdFileInfo.cFileName) + 1;
        requiredSize += (DWORD)len;
        if (requiredSize <= ReturnBufferSize)
        {
            strcpyW(pBuffer, wfdFileInfo.cFileName);
            pBuffer = &pBuffer[len];
        }
        SetupCloseInfFile(hInf);
    } while (FindNextFileW(hSearch, &wfdFileInfo));
    FindClose(hSearch);

    requiredSize += 1; /* Final NULL char */
    if (requiredSize <= ReturnBufferSize)
    {
        *pBuffer = '\0';
        ret = TRUE;
    }
    else
    {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        ret = FALSE;
    }
    if (RequiredSize)
        *RequiredSize = requiredSize;

cleanup:
    MyFree(pFullFileName);
    return ret;
}
#else
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    ASSERT(0);
    return 0;
}
#endif

/***********************************************************************
 *		SetupGetInfFileListA    (SETUPAPI.@)
 */
BOOL WINAPI
SetupGetInfFileListA(
    IN PCSTR DirectoryPath OPTIONAL,
    IN DWORD InfStyle,
    IN OUT PSTR ReturnBuffer OPTIONAL,
    IN DWORD ReturnBufferSize OPTIONAL,
    OUT PDWORD RequiredSize OPTIONAL)
#if !NT_API
{    PWSTR DirectoryPathW = NULL;
    PWSTR ReturnBufferW = NULL;
    BOOL ret = FALSE;

    TRACE("%s %lx %p %ld %p\n", debugstr_a(DirectoryPath), InfStyle,
        ReturnBuffer, ReturnBufferSize, RequiredSize);

    if (DirectoryPath != NULL)
    {
        DirectoryPathW = pSetupMultiByteToUnicode(DirectoryPath, CP_ACP);
        if (DirectoryPathW == NULL) goto Cleanup;
    }

    if (ReturnBuffer != NULL && ReturnBufferSize != 0)
    {
        ReturnBufferW = MyMalloc(ReturnBufferSize * sizeof(WCHAR));
        if (ReturnBufferW == NULL) goto Cleanup;
    }

    ret = SetupGetInfFileListW(DirectoryPathW, InfStyle, ReturnBufferW, ReturnBufferSize, RequiredSize);

    if (ret && ReturnBufferW != NULL)
    {
        ret = WideCharToMultiByte(CP_ACP, 0, ReturnBufferW, -1, ReturnBuffer, ReturnBufferSize, NULL, NULL) != 0;
    }

Cleanup:
    MyFree(DirectoryPathW);
    MyFree(ReturnBufferW);

    return ret;
}
#else
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    ASSERT(0);
    return 0;
}
#endif

/***********************************************************************
 *		SetupDiGetINFClassW    (SETUPAPI.@)
 */
BOOL WINAPI
SetupDiGetINFClassW(
    IN PCWSTR InfName,
    OUT LPGUID ClassGuid,
    OUT PWSTR ClassName,
    IN DWORD ClassNameSize,
    OUT PDWORD RequiredSize OPTIONAL)
#if !NT_API
{    HINF hInf = INVALID_HANDLE_VALUE;
    BOOL ret = FALSE;

    TRACE("%s %p %p %ld %p\n", debugstr_w(InfName), ClassGuid,
        ClassName, ClassNameSize, RequiredSize);

    /* Open .inf file */
    hInf = SetupOpenInfFileW(InfName, NULL, INF_STYLE_WIN4, NULL);
    if (hInf == INVALID_HANDLE_VALUE)
        goto cleanup;

    ret = PARSER_GetInfClassW(hInf, ClassGuid, ClassName, ClassNameSize, RequiredSize);

cleanup:
    if (hInf != INVALID_HANDLE_VALUE)
       SetupCloseInfFile(hInf);

    TRACE("Returning %d\n", ret);
    return ret;
}
#else
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    ASSERT(0);
    return 0;
}
#endif

/***********************************************************************
 *      SetupDiGetINFClassA    (SETUPAPI.@)
 */
BOOL WINAPI SetupDiGetINFClassA(
    IN PCSTR InfName,
    OUT LPGUID ClassGuid,
    OUT PSTR ClassName,
    IN DWORD ClassNameSize,
    OUT PDWORD RequiredSize OPTIONAL)
#if !NT_API
{    PWSTR InfNameW = NULL;
    PWSTR ClassNameW = NULL;
    BOOL ret = FALSE;

    TRACE("%s %p %p %ld %p\n", debugstr_a(InfName), ClassGuid,
        ClassName, ClassNameSize, RequiredSize);

    if (InfName != NULL)
    {
        InfNameW = pSetupMultiByteToUnicode(InfName, CP_ACP);
        if (InfNameW == NULL) goto Cleanup;
    }

    if (ClassName != NULL && ClassNameSize != 0)
    {
        ClassNameW = MyMalloc(ClassNameSize * sizeof(WCHAR));
        if (ClassNameW == NULL) goto Cleanup;
    }

    ret = SetupDiGetINFClassW(InfNameW, ClassGuid, ClassNameW, ClassNameSize, RequiredSize);

    if (ret && ClassNameW != NULL)
    {
        ret = WideCharToMultiByte(CP_ACP, 0, ClassNameW, -1, ClassName, ClassNameSize, NULL, NULL) != 0;
    }

Cleanup:
    MyFree(InfNameW);
    MyFree(ClassNameW);

    return ret;
}
#else
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    ASSERT(0);
    return 0;
}
#endif

#if !NT_API

BOOL EnumerateSectionsStartingWith(
    IN HINF hInf,
    IN LPCWSTR pStr,
    IN FIND_CALLBACK Callback,
    IN PVOID Context)
{    struct inf_file *file = (struct inf_file *)hInf;
    size_t len = strlenW(pStr);
    unsigned int i;

    for (i = 0; i < file->nb_sections; i++)
    {
        if (strncmpiW(pStr, file->sections[i]->name, len) == 0)
        {
            if (!Callback(file->sections[i]->name, Context))
                return FALSE;
        }
    }
    return TRUE;
}

#else
#endif

/* EOF */
