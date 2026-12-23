
undefined8 sqlite3_set_authorizer(long param_1,long param_2,undefined8 param_3)

{
  long lVar1;
  
  *(long *)(param_1 + 0x1f0) = param_2;
  *(undefined8 *)(param_1 + 0x1f8) = param_3;
  if (param_2 != 0) {
    for (lVar1 = *(long *)(param_1 + 8); lVar1 != 0; lVar1 = *(long *)(lVar1 + 0x10)) {
      *(ushort *)(lVar1 + 0xce) = *(ushort *)(lVar1 + 0xce) & 0xfffc | 2;
    }
  }
  return 0;
}

