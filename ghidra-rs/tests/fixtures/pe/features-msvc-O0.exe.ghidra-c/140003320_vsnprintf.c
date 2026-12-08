
/* Library Function - Single Match
    vsnprintf
   
   Library: Visual Studio 2019 Release */

int __cdecl vsnprintf(char *_DstBuf,size_t _MaxCount,char *_Format,va_list _ArgList)

{
  ulonglong *puVar1;
  int local_14;
  
  puVar1 = (ulonglong *)FUN_140003200();
  local_14 = __stdio_common_vsprintf(*puVar1 | 2,_DstBuf,_MaxCount,_Format,0,_ArgList);
  if (local_14 < 0) {
    local_14 = -1;
  }
  return local_14;
}

