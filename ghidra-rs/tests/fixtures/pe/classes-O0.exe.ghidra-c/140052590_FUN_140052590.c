
undefined8 * FUN_140052590(undefined8 *param_1,uint param_2)

{
  undefined1 (*pauVar1) [16];
  uint uVar2;
  ulonglong uVar3;
  int iVar4;
  ulonglong uVar5;
  uint uVar6;
  
  iVar4 = (int)(param_2 + 0x1f) >> 5;
  if (*(int *)(param_1 + 1) < iVar4) {
    FUN_140054ae0(param_1);
    param_1 = FUN_140054940(iVar4);
  }
  uVar6 = param_2 & 0x1f;
  pauVar1 = (undefined1 (*) [16])(param_1 + 3);
  uVar2 = (uint)(uVar6 != 0) + ((int)param_2 >> 5);
  *(uint *)((longlong)param_1 + 0x14) = uVar2;
  if (uVar2 != 0 && SCARRY4((uint)(uVar6 != 0),(int)param_2 >> 5) == (int)uVar2 < 0) {
    uVar3 = (longlong)param_1 + (ulonglong)uVar2 * 4 + 0x18;
    uVar5 = (longlong)param_1 + 0x1cU;
    if ((longlong)param_1 + 0x1cU < uVar3) {
      uVar5 = uVar3;
    }
    uVar5 = (uVar5 - (longlong)param_1) - 0x19 & 0xfffffffffffffffc;
    FUN_140011c90(pauVar1,(uint)CONCAT71((uint7)(uint3)((int)param_2 >> 0xd),0xff),uVar5 + 4);
    pauVar1 = (undefined1 (*) [16])((longlong)param_1 + uVar5 + 0x1c);
  }
  if (uVar6 != 0) {
    *(uint *)(pauVar1[-1] + 0xc) = *(uint *)(pauVar1[-1] + 0xc) >> (0x20U - (char)uVar6 & 0x1f);
  }
  return param_1;
}

