
undefined8
FUN_14004c050(longlong param_1,longlong param_2,longlong *param_3,ushort *param_4,int param_5,
             int param_6,longlong param_7)

{
  longlong lVar1;
  undefined8 *puVar2;
  undefined8 *puVar3;
  longlong lVar4;
  undefined8 *puVar5;
  ulonglong uVar6;
  ushort uVar7;
  int iVar8;
  undefined4 local_6c;
  longlong local_68;
  longlong local_60;
  longlong *local_58;
  longlong local_50;
  undefined8 *local_48;
  
  if (param_6 < 1) {
    return 0;
  }
  if (param_5 < *(int *)(param_7 + 0x50)) {
    uVar6 = 0;
  }
  else {
    uVar6 = 1;
    if ((((*(int *)(param_7 + 0x54) <= param_5) && (uVar6 = 2, *(int *)(param_7 + 0x58) <= param_5))
        && (uVar6 = 3, *(int *)(param_7 + 0x5c) <= param_5)) &&
       (uVar6 = 4, *(int *)(param_7 + 0x60) <= param_5)) {
      uVar6 = (ulonglong)(*(int *)(param_7 + 100) <= param_5) + 5;
    }
  }
  lVar1 = *(longlong *)(param_1 + 0x50);
  local_48 = (undefined8 *)*param_3;
  puVar5 = *(undefined8 **)(param_7 + 0x20 + uVar6 * 8);
  lVar4 = (longlong)param_5;
  local_68 = (longlong)(param_6 + param_5);
  local_60 = param_2;
  local_58 = param_3;
  local_50 = param_1;
  while( true ) {
    lVar4 = lVar4 + 1;
    uVar7 = *(ushort *)(*(longlong *)(param_7 + 0x18) + -2 + lVar4 * 2);
    if (((*(char *)(lVar1 + 1) == '\0') && (*(char *)(lVar1 + 2) == '\0')) ||
       (puVar3 = (undefined8 *)FUN_14004b090(local_50,(uint)uVar7,&local_6c),
       puVar3 == (undefined8 *)0x0)) {
      if ((longlong)local_48 - local_60 < (longlong)(ulonglong)uVar7) {
        return 1;
      }
      puVar3 = (undefined8 *)((longlong)local_48 - (ulonglong)uVar7);
      local_48 = puVar3;
    }
    else {
    }
    puVar2 = *(undefined8 **)(*(longlong *)(param_7 + 0x10) + -8 + lVar4 * 8);
    if ((puVar2 < puVar5) && (puVar5 < (undefined8 *)((longlong)puVar2 + (ulonglong)uVar7))) break;
    FUN_1400d2ad0(puVar3,puVar2,(ulonglong)uVar7);
    uVar7 = (short)puVar3 - (short)lVar1;
    *param_4 = uVar7 * 0x100 | uVar7 >> 8;
    if (local_68 <= lVar4) {
      *local_58 = (longlong)local_48;
      return 0;
    }
    iVar8 = (int)uVar6;
    if (*(int *)(param_7 + 0x50 + (longlong)iVar8 * 4) <= lVar4) {
      uVar6 = (ulonglong)(iVar8 + 1);
      puVar5 = *(undefined8 **)(param_7 + 0x28 + (longlong)iVar8 * 8);
    }
    param_4 = param_4 + 1;
  }
  FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,0x11c5a);
  return 1;
}

