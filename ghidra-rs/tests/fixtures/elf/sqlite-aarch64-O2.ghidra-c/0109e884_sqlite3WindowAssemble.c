
long sqlite3WindowAssemble
               (undefined8 *param_1,long param_2,long param_3,long param_4,undefined8 *param_5)

{
  ____u8 dest;
  ulong len;
  ____const_u8 src;
  
  if (param_2 == 0) {
    if (param_3 != 0) {
      exprListDeleteNN(*param_1,param_3);
    }
    if (param_4 != 0) {
      exprListDeleteNN(*param_1,param_4);
    }
  }
  else {
    *(long *)(param_2 + 0x10) = param_3;
    *(long *)(param_2 + 0x18) = param_4;
    if (param_5 != (undefined8 *)0x0) {
      src = (____const_u8)*param_5;
      if (src == (____const_u8)0x0) {
        *(undefined8 *)(param_2 + 8) = 0;
      }
      else {
        len = (ulong)*(uint *)(param_5 + 1);
        dest = (____u8)sqlite3DbMallocRawNN(*param_1,len + 1);
        if (dest != (____u8)0x0) {
          memcpyFast(dest,src,len);
          dest[len] = 0;
        }
        *(____u8 *)(param_2 + 8) = dest;
      }
    }
  }
  return param_2;
}

