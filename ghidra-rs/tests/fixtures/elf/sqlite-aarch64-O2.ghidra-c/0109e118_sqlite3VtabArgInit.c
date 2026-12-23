
void sqlite3VtabArgInit(undefined8 *param_1)

{
  ____u8 dest;
  long lVar1;
  ____const_u8 src;
  usize len;
  
  src = (____const_u8)param_1[0x2b];
  if ((src != (____const_u8)0x0) && (lVar1 = param_1[0x27], lVar1 != 0)) {
    len = (usize)*(int *)(param_1 + 0x2c);
    dest = (____u8)sqlite3DbMallocRawNN(*param_1,len + 1);
    if (dest != (____u8)0x0) {
      memcpyFast(dest,src,len);
      dest[len] = 0;
    }
    addModuleArgument(param_1,lVar1,dest);
  }
  param_1[0x2b] = 0;
  *(undefined4 *)(param_1 + 0x2c) = 0;
  return;
}

