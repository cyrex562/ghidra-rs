
char * sqlite3_filename_wal(void)

{
  char *__s;
  size_t sVar1;
  char *pcVar2;
  
  __s = (char *)sqlite3_filename_journal();
  pcVar2 = (char *)0x0;
  if (__s != (char *)0x0) {
    sVar1 = strlen(__s);
    pcVar2 = __s + (ulong)((uint)sVar1 & 0x3fffffff) + 1;
  }
  return pcVar2;
}

