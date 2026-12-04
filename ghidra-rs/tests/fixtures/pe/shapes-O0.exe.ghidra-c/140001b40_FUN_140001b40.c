
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

uint FUN_140001b40(uint param_1,longlong param_2)

{
  int iVar1;
  uint uVar2;
  int iVar3;
  int iVar4;
  longlong lVar5;
  longlong lVar6;
  ulonglong uVar7;
  undefined8 uVar8;
  float fVar9;
  double dVar10;
  double dVar11;
  char *local_c8;
  longlong local_b8;
  int local_b0;
  int local_ac;
  int local_a8;
  int local_a4;
  int *local_a0;
  uint local_94;
  undefined4 local_90;
  int iStack_8c;
  uint local_88;
  undefined4 uStack_84;
  longlong local_80;
  uint local_74;
  undefined4 local_70;
  uint local_6c;
  int local_68 [4];
  undefined8 local_58;
  undefined8 local_50;
  undefined4 local_48;
  byte local_38 [40];
  ulonglong local_10;
  
  local_b8 = param_2;
  FUN_1400025e0();
  local_10 = DAT_140037090 ^ (ulonglong)&local_b8;
  local_70 = 0;
  local_80 = local_b8;
  uStack_84 = 2;
  local_90 = 5;
  iStack_8c = param_1 + 1;
  local_68[0] = 0;
  local_68[1] = 0;
  local_68[2] = 4;
  local_68[3] = 3;
  local_6c = 0x35;
  local_58 = 0x400000001;
  local_50 = 0x1000000009;
  local_48 = 0x19;
  local_88 = param_1;
  local_74 = param_1;
  local_b0 = FUN_140001000(CONCAT44(2,param_1),CONCAT44(iStack_8c,5));
  iVar1 = FUN_140001040(local_68);
  local_94 = local_b0 + iVar1;
  FUN_140001070(local_68,local_74);
  iVar1 = FUN_140001040(local_68);
  local_94 = iVar1 + local_94;
  local_ac = FUN_1400010c0(0x11223344);
  fVar9 = FUN_140001100(1.0);
  local_94 = local_ac + (int)fVar9 + local_94;
  dVar10 = FUN_140001130();
  local_a8 = (int)dVar10;
  if ((int)local_74 < 2) {
    local_c8 = "nut";
  }
  else {
    local_c8 = *(char **)(local_80 + 8);
  }
  iVar1 = FUN_1400011b0(local_c8);
  local_94 = local_a8 + iVar1 + local_94;
  iVar1 = FUN_140001210("mississippi",'s');
  local_94 = iVar1 + local_94;
  FUN_140001260((longlong)local_38,0x14002a124);
  uVar2 = FUN_140001300(local_38);
  local_94 = uVar2 + local_94;
  dVar10 = FUN_140001350(1.0,5.0,0.25);
  fVar9 = FUN_140001390(1.5,local_74);
  dVar11 = FUN_1400013c0((double)(int)local_74);
  local_94 = (int)(dVar10 + (double)fVar9 + dVar11) + local_94;
  iVar1 = FUN_140001420((double)(int)local_74 * 400.5);
  local_94 = iVar1 + local_94;
  iVar1 = FUN_140001480(1,5,local_74);
  uVar2 = FUN_140001540(&local_6c);
  local_94 = iVar1 + uVar2 + local_94;
  uVar8 = 3;
  iVar1 = FUN_1400015b0(4,1,2,3);
  local_94 = iVar1 + local_94;
  iVar1 = FUN_140001680((longlong)&local_58,5,0x19);
  iVar3 = FUN_140001750(local_74,1);
  iVar4 = FUN_140001810(local_74 * 0x14);
  local_94 = iVar1 + iVar3 + iVar4 + local_94;
  iVar1 = FUN_140001870((int)local_74 % 3,6,7);
  local_94 = iVar1 + local_94;
  local_a0 = (int *)0x0;
  for (local_a4 = 0; local_a4 < (int)(local_74 + 3); local_a4 = local_a4 + 1) {
    local_a0 = FUN_1400018c0(local_a0,local_a4 * local_a4);
  }
  iVar1 = FUN_140001900(local_a0);
  local_94 = iVar1 + local_94;
  FUN_140001940(local_a0);
  iVar1 = FUN_140001980(local_74 + 8);
  local_94 = iVar1 + local_94;
  lVar5 = FUN_1400019d0(DAT_140037008,(longlong)(int)local_74);
  lVar6 = FUN_140001a00(DAT_140037008,(longlong)(int)local_74);
  uVar7 = FUN_140001a40(DAT_140037008,1000);
  local_94 = (int)lVar5 + (int)lVar6 + (int)uVar7 + local_94;
  uVar7 = (ulonglong)local_74;
  iVar1 = FUN_140001a80(local_74 * -0x40,0x80000000,(byte)local_74);
  local_94 = iVar1 + local_94;
  iVar1 = FUN_140001ad0();
  iVar3 = FUN_140001ad0();
  iVar4 = FUN_140001af0(local_74);
  local_94 = iVar1 + iVar3 + iVar4 + _DAT_140037000 + local_94;
  FUN_140001650("total",local_94,uVar7,uVar8);
  uVar2 = local_94 & 0xff;
  if (DAT_140037090 != (local_10 ^ (ulonglong)&local_b8)) {
    FUN_140003ae0();
  }
  return uVar2;
}

