
/* WARNING: Removing unreachable block (ram,0x0023b400) */
/* WARNING: Removing unreachable block (ram,0x0023b418) */

size_t strlen(char *__s)

{
  longlong lVar1;
  longlong lVar2;
  
  lVar1 = 0;
  do {
    lVar2 = lVar1;
    lVar1 = lVar2 + 1;
  } while (__s[lVar2] != '\0');
  return (size_t)lVar2;
}

