
void FUN_1400740c0(longlong param_1,longlong param_2,int param_3)

{
  int iVar1;
  longlong lVar2;
  int iVar3;
  ulonglong uVar4;
  undefined1 uVar5;
  undefined4 in_register_00000084;
  longlong lVar6;
  
  if (*(longlong *)(param_1 + 0x10) != 0) {
    uVar4 = FUN_140074a40((ulonglong *)param_1,(byte *)param_2,
                          CONCAT44(in_register_00000084,param_3));
    iVar3 = (int)uVar4;
    if (iVar3 != param_3) {
      if ((param_2 == 0) || (uVar5 = 0x4e, (*(byte *)(param_2 + 6) & 0x20) == 0)) {
        uVar5 = 0x4f;
      }
      lVar2 = *(longlong *)(param_1 + 0x10);
      iVar1 = *(int *)(lVar2 + 0x98);
      lVar6 = (longlong)iVar1;
      if (iVar1 < *(int *)(lVar2 + 0x9c)) {
        *(int *)(lVar2 + 0x98) = iVar1 + 1;
        lVar2 = *(longlong *)(lVar2 + 0x90);
        *(undefined1 *)(lVar2 + lVar6 * 0x18) = uVar5;
        *(undefined2 *)(lVar2 + 2 + lVar6 * 0x18) = 0;
        *(int *)(lVar2 + 4 + lVar6 * 0x18) = iVar3;
        *(int *)(lVar2 + 8 + lVar6 * 0x18) = param_3;
        *(undefined4 *)(lVar2 + 0xc + lVar6 * 0x18) = 0;
        *(undefined8 *)(lVar2 + 0x10 + lVar6 * 0x18) = 0;
        *(undefined1 *)(lVar2 + 1 + lVar6 * 0x18) = 0;
      }
      else {
        FUN_1400535b0(lVar2,uVar5,iVar3,param_3,0);
      }
    }
  }
  return;
}

