
int FUN_0042b42e(int param_1,uint param_2)

{
  int iVar1;
  uint uVar2;
  
  iVar1 = param_1 + *(int *)(param_1 + 0x3c);
  uVar2 = (uint)*(ushort *)(iVar1 + 6);
  if (uVar2 != 0) {
    iVar1 = iVar1 + (uint)*(ushort *)(iVar1 + 0x14) + 0x18;
    do {
      if ((*(uint *)(iVar1 + 0xc) <= param_2) &&
         (param_2 < *(int *)(iVar1 + 8) + *(uint *)(iVar1 + 0xc))) {
        return iVar1;
      }
      iVar1 = iVar1 + 0x28;
      uVar2 = uVar2 - 1;
    } while (uVar2 != 0);
  }
  return 0;
}

