
undefined8 FUN_140017e90(longlong *param_1,int param_2)

{
  int iVar1;
  uint uVar2;
  undefined8 uVar3;
  uint uVar4;
  
  iVar1 = *(int *)((longlong)param_1 + 0x2e4);
  if (param_2 < 0xc) {
    uVar2 = (uint)(byte)(&DAT_140108804)[param_2];
    uVar4 = (uint)(byte)(&DAT_140108810)[param_2];
  }
  else {
    uVar4 = param_2 * 100 - 0x368;
    uVar2 = 100;
  }
  if ((iVar1 < (int)(uVar4 + uVar2)) && (uVar2 = iVar1 - uVar4, uVar2 == 0 || iVar1 < (int)uVar4)) {
    uVar3 = 0;
  }
  else {
    (**(code **)(*param_1 + 0x70))(*param_1,uVar2 * 1000);
    uVar3 = 1;
  }
  return uVar3;
}

