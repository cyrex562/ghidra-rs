
ulong sqlite3_vfs_register(long param_1,int param_2)

{
  long lVar1;
  ulong uVar2;
  
  uVar2 = sqlite3_initialize();
  if ((int)uVar2 != 0) {
    return uVar2;
  }
  vfsUnlink(param_1);
  lVar1 = vfsList;
  if ((param_2 == 0) && (vfsList != 0)) {
    *(undefined8 *)(param_1 + 0x10) = *(undefined8 *)(vfsList + 0x10);
    *(long *)(lVar1 + 0x10) = param_1;
    return uVar2 & 0xffffffff;
  }
  *(long *)(param_1 + 0x10) = vfsList;
  vfsList = param_1;
  return uVar2 & 0xffffffff;
}

