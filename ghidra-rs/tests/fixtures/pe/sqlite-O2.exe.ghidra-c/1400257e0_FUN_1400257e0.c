
undefined8 FUN_1400257e0(longlong param_1,undefined4 *param_2)

{
  int *piVar1;
  int iVar2;
  undefined8 uVar3;
  int iVar4;
  undefined8 local_88;
  undefined8 uStack_80;
  undefined8 local_78;
  undefined8 uStack_70;
  undefined8 local_68;
  undefined8 uStack_60;
  int local_58;
  int iStack_54;
  int iStack_50;
  int iStack_4c;
  int local_48;
  int iStack_44;
  int iStack_40;
  int iStack_3c;
  int local_38;
  int iStack_34;
  int iStack_30;
  int iStack_2c;
  
  piVar1 = (int *)**(longlong **)(param_1 + 0x30);
  local_58 = *piVar1;
  iStack_54 = piVar1[1];
  iStack_50 = piVar1[2];
  iStack_4c = piVar1[3];
  local_48 = piVar1[4];
  iStack_44 = piVar1[5];
  iStack_40 = piVar1[6];
  iStack_3c = piVar1[7];
  local_38 = piVar1[8];
  iStack_34 = piVar1[9];
  iStack_30 = piVar1[10];
  iStack_2c = piVar1[0xb];
  if (*(char *)(param_1 + 0x3f) != '\x02') {
    (**(code **)(**(longlong **)(param_1 + 8) + 0x78))();
  }
  local_88 = *(undefined8 *)(piVar1 + 0xc);
  uStack_80 = *(undefined8 *)(piVar1 + 0xe);
  local_78 = *(undefined8 *)(piVar1 + 0x10);
  uStack_70 = *(undefined8 *)(piVar1 + 0x12);
  local_68 = *(undefined8 *)(piVar1 + 0x14);
  uStack_60 = *(undefined8 *)(piVar1 + 0x16);
  iVar2 = FUN_1400d1db0((longlong)&local_58,(longlong)&local_88,0x30);
  uVar3 = 1;
  if ((iVar2 == 0) && ((char)iStack_4c != '\0')) {
    iVar2 = local_58 + iStack_54 + local_58 + iStack_50;
    iVar4 = iStack_54 + local_58 + iStack_4c + iVar2;
    iVar2 = iVar2 + iVar4 + local_48;
    iVar4 = iVar4 + iStack_44 + iVar2;
    iVar2 = iVar2 + iVar4 + iStack_40;
    iVar4 = iVar4 + iStack_3c + iVar2;
    iVar2 = iVar2 + iVar4 + local_38;
    if ((iVar2 == iStack_30) && (iVar4 + iStack_34 + iVar2 == iStack_2c)) {
      iVar2 = FUN_1400d1db0(param_1 + 0x48,(longlong)&local_58,0x30);
      uVar3 = 0;
      if (iVar2 != 0) {
        *param_2 = 1;
        *(ulonglong *)(param_1 + 0x68) = CONCAT44(iStack_34,local_38);
        *(ulonglong *)(param_1 + 0x70) = CONCAT44(iStack_2c,iStack_30);
        *(ulonglong *)(param_1 + 0x58) = CONCAT44(iStack_44,local_48);
        *(ulonglong *)(param_1 + 0x60) = CONCAT44(iStack_3c,iStack_40);
        *(ulonglong *)(param_1 + 0x48) = CONCAT44(iStack_54,local_58);
        *(ulonglong *)(param_1 + 0x50) = CONCAT44(iStack_4c,iStack_50);
        *(uint *)(param_1 + 0x38) =
             CONCAT22(*(undefined2 *)(param_1 + 0x56),*(undefined2 *)(param_1 + 0x56)) & 0x1fe00;
      }
    }
  }
  return uVar3;
}

