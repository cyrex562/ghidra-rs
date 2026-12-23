
void FUN_0042b008(uint *param_1,undefined4 param_2,uint param_3,uint param_4,uint param_5,
                 uint param_6,uint param_7,uint param_8,uint param_9,uint param_10,int *param_11)

{
  bool bVar1;
  bool bVar2;
  longlong lVar3;
  longlong lVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint extraout_r2;
  uint extraout_r3;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  undefined8 uVar15;
  
  uVar7 = (int)param_10 >> 0x1f;
  uVar5 = param_7 ^ uVar7;
  uVar9 = param_8 ^ uVar7;
  uVar12 = param_9 ^ uVar7;
  bVar1 = uVar9 - uVar7 < (uint)(uVar7 <= uVar5);
  uVar8 = (int)param_6 >> 0x1f;
  uVar6 = param_3 ^ uVar8;
  uVar10 = param_4 ^ uVar8;
  bVar2 = uVar10 - uVar8 < (uint)(uVar8 <= uVar6);
  uVar11 = param_5 ^ uVar8;
  uVar15 = FUN_0042a6ae(uVar6 - uVar8,(uVar10 - uVar8) - (uint)(uVar8 > uVar6),
                        (uVar11 - uVar8) - (uint)(uVar8 >= uVar10 && !bVar2),
                        ((param_6 ^ uVar8) - uVar8) -
                        (uint)(uVar11 <= uVar8 && (uint)(uVar8 < uVar10 || bVar2) <= uVar11 - uVar8)
                        ,uVar5 - uVar7,(uVar9 - uVar7) - (uint)(uVar7 > uVar5),
                        (uVar12 - uVar7) - (uint)(uVar7 >= uVar9 && !bVar1),
                        ((param_10 ^ uVar7) - uVar7) -
                        (uint)(uVar12 <= uVar7 && (uint)(uVar7 < uVar9 || bVar1) <= uVar12 - uVar7),
                        (uint *)0x0);
  uVar10 = (int)(param_10 ^ param_6) >> 0x1f;
  uVar7 = (uint)uVar15 ^ uVar10;
  uVar5 = (uint)((ulonglong)uVar15 >> 0x20) ^ uVar10;
  uVar8 = uVar7 - uVar10;
  uVar6 = extraout_r2 ^ uVar10;
  bVar1 = uVar5 - uVar10 < (uint)(uVar10 <= uVar7);
  uVar7 = (uVar5 - uVar10) - (uint)(uVar10 > uVar7);
  uVar9 = (uVar6 - uVar10) - (uint)(uVar10 >= uVar5 && !bVar1);
  uVar5 = ((extraout_r3 ^ uVar10) - uVar10) -
          (uint)(uVar6 <= uVar10 && (uint)(uVar10 < uVar5 || bVar1) <= uVar6 - uVar10);
  uVar13 = (uint)((ulonglong)uVar8 * (ulonglong)param_7);
  *param_1 = uVar8;
  param_1[1] = uVar7;
  param_1[2] = uVar9;
  param_1[3] = uVar5;
  lVar4 = (ulonglong)uVar7 * (ulonglong)param_7 + ((ulonglong)uVar8 * (ulonglong)param_7 >> 0x20);
  uVar12 = (uint)((ulonglong)lVar4 >> 0x20);
  lVar3 = (ulonglong)uVar8 * (ulonglong)param_8;
  uVar10 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar14 = (uint)(lVar4 + lVar3);
  uVar11 = (uint)((ulonglong)param_7 * (ulonglong)uVar9);
  uVar6 = (uint)((ulonglong)param_9 * (ulonglong)uVar8);
  lVar3 = (ulonglong)uVar7 * (ulonglong)param_8 +
          (ulonglong)
          CONCAT14(CARRY4(uVar12,uVar10) ||
                   CARRY4(uVar12 + uVar10,(uint)CARRY4((uint)lVar3,(uint)lVar4)),
                   (int)((ulonglong)(lVar4 + lVar3) >> 0x20)) +
          CONCAT44(param_10 * uVar8 +
                   param_9 * uVar7 + (int)((ulonglong)param_9 * (ulonglong)uVar8 >> 0x20) +
                   param_8 * uVar9 +
                   param_7 * uVar5 + (int)((ulonglong)param_7 * (ulonglong)uVar9 >> 0x20) +
                   (uint)CARRY4(uVar6,uVar11),uVar6 + uVar11);
  uVar7 = (uint)lVar3;
  bVar1 = param_4 - uVar14 < (uint)(uVar13 <= param_3);
  *param_11 = param_3 - uVar13;
  param_11[1] = (param_4 - uVar14) - (uint)(uVar13 > param_3);
  param_11[2] = (param_5 - uVar7) - (uint)(uVar14 >= param_4 && !bVar1);
  param_11[3] = (param_6 - (int)((ulonglong)lVar3 >> 0x20)) -
                (uint)(param_5 <= uVar7 && (uint)(uVar14 < param_4 || bVar1) <= param_5 - uVar7);
  return;
}

