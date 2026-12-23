
void FUN_0042a70c(int *param_1,undefined4 param_2,uint param_3,uint param_4,uint param_5,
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
  uint uVar9;
  uint uVar10;
  uint local_30;
  uint uStack_2c;
  uint uStack_28;
  uint uStack_24;
  
  uVar3 = (int)param_10 >> 0x1f;
  uVar8 = param_7 ^ uVar3;
  uVar5 = param_8 ^ uVar3;
  uVar9 = param_9 ^ uVar3;
  bVar1 = uVar5 - uVar3 < (uint)(uVar3 <= uVar8);
  uVar4 = (int)param_6 >> 0x1f;
  uVar6 = param_3 ^ uVar4;
  uVar7 = param_4 ^ uVar4;
  uVar10 = param_5 ^ uVar4;
  bVar2 = uVar7 - uVar4 < (uint)(uVar4 <= uVar6);
  FUN_00429f1e(uVar6 - uVar4,(uVar7 - uVar4) - (uint)(uVar4 > uVar6),
               (uVar10 - uVar4) - (uint)(uVar4 >= uVar7 && !bVar2),
               ((param_6 ^ uVar4) - uVar4) -
               (uint)(uVar10 <= uVar4 && (uint)(uVar4 < uVar7 || bVar2) <= uVar10 - uVar4),
               uVar8 - uVar3,(uVar5 - uVar3) - (uint)(uVar3 > uVar8),
               (uVar9 - uVar3) - (uint)(uVar3 >= uVar5 && !bVar1),
               ((param_10 ^ uVar3) - uVar3) -
               (uint)(uVar9 <= uVar3 && (uint)(uVar3 < uVar5 || bVar1) <= uVar9 - uVar3),&local_30);
  uStack_2c = uStack_2c ^ uVar4;
  local_30 = local_30 ^ uVar4;
  uStack_28 = uStack_28 ^ uVar4;
  bVar1 = uStack_2c - uVar4 < (uint)(uVar4 <= local_30);
  *param_1 = local_30 - uVar4;
  param_1[1] = (uStack_2c - uVar4) - (uint)(uVar4 > local_30);
  param_1[2] = (uStack_28 - uVar4) - (uint)(uVar4 >= uStack_2c && !bVar1);
  param_1[3] = ((uStack_24 ^ uVar4) - uVar4) -
               (uint)(uStack_28 <= uVar4 && (uint)(uVar4 < uStack_2c || bVar1) <= uStack_28 - uVar4)
  ;
  return;
}

