
void FUN_0042adda(int *param_1,undefined4 param_2,uint param_3,uint param_4,uint param_5,
                 uint param_6,uint param_7,uint param_8,uint param_9,uint param_10)

{
  bool bVar1;
  bool bVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint extraout_r2;
  uint extraout_r3;
  uint uVar9;
  uint uVar10;
  undefined8 uVar11;
  
  uVar5 = (int)param_10 >> 0x1f;
  uVar6 = param_7 ^ uVar5;
  uVar3 = param_8 ^ uVar5;
  uVar9 = param_9 ^ uVar5;
  bVar1 = uVar3 - uVar5 < (uint)(uVar5 <= uVar6);
  uVar8 = (int)param_6 >> 0x1f;
  uVar4 = param_3 ^ uVar8;
  uVar7 = param_4 ^ uVar8;
  uVar10 = param_5 ^ uVar8;
  bVar2 = uVar7 - uVar8 < (uint)(uVar8 <= uVar4);
  uVar11 = FUN_0042a6ae(uVar4 - uVar8,(uVar7 - uVar8) - (uint)(uVar8 > uVar4),
                        (uVar10 - uVar8) - (uint)(uVar8 >= uVar7 && !bVar2),
                        ((param_6 ^ uVar8) - uVar8) -
                        (uint)(uVar10 <= uVar8 && (uint)(uVar8 < uVar7 || bVar2) <= uVar10 - uVar8),
                        uVar6 - uVar5,(uVar3 - uVar5) - (uint)(uVar5 > uVar6),
                        (uVar9 - uVar5) - (uint)(uVar5 >= uVar3 && !bVar1),
                        ((param_10 ^ uVar5) - uVar5) -
                        (uint)(uVar9 <= uVar5 && (uint)(uVar5 < uVar3 || bVar1) <= uVar9 - uVar5),
                        (uint *)0x0);
  uVar4 = (int)(param_10 ^ param_6) >> 0x1f;
  uVar5 = (uint)uVar11 ^ uVar4;
  uVar8 = (uint)((ulonglong)uVar11 >> 0x20) ^ uVar4;
  uVar3 = extraout_r2 ^ uVar4;
  bVar1 = uVar8 - uVar4 < (uint)(uVar4 <= uVar5);
  *param_1 = uVar5 - uVar4;
  param_1[1] = (uVar8 - uVar4) - (uint)(uVar4 > uVar5);
  param_1[2] = (uVar3 - uVar4) - (uint)(uVar4 >= uVar8 && !bVar1);
  param_1[3] = ((extraout_r3 ^ uVar4) - uVar4) -
               (uint)(uVar3 <= uVar4 && (uint)(uVar4 < uVar8 || bVar1) <= uVar3 - uVar4);
  return;
}

