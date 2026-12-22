
undefined8 unixWrite(long param_1,long param_2,int param_3,long param_4)

{
  int iVar1;
  undefined8 uVar2;
  
  while( true ) {
    iVar1 = seekAndWriteFd(*(undefined4 *)(param_1 + 0x18),param_4,param_2,param_3,param_1 + 0x20);
    if ((param_3 <= iVar1) || (iVar1 < 1)) break;
    param_3 = param_3 - iVar1;
    param_4 = param_4 + iVar1;
    param_2 = param_2 + iVar1;
  }
  uVar2 = 0;
  if ((iVar1 < param_3) && ((-1 < iVar1 || (uVar2 = 0x30a, *(int *)(param_1 + 0x20) == 0x1c)))) {
    *(undefined4 *)(param_1 + 0x20) = 0;
    return 0xd;
  }
  return uVar2;
}

