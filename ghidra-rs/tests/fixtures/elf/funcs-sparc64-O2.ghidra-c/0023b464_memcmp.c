
/* WARNING: Removing unreachable block (ram,0x0023b464) */
/* WARNING: Removing unreachable block (ram,0x0023b49c) */

int memcmp(void *__s1,void *__s2,size_t __n)

{
  ulonglong uVar1;
  
  uVar1 = (ulonglong)__n;
  while( true ) {
    if (uVar1 == 0) {
      return 0;
    }
    if ((uint)*(byte *)__s1 - (uint)*(byte *)__s2 != 0) break;
    uVar1 = uVar1 - 1;
    __s2 = (void *)((longlong)__s2 + 1);
    __s1 = (void *)((longlong)__s1 + 1);
  }
  return (uint)*(byte *)__s1 - (uint)*(byte *)__s2;
}

