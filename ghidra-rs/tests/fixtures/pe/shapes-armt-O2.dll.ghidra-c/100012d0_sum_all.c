
int sum_all(uint param_1)

{
  int iVar1;
  uint uVar2;
  int iVar3;
  int *piVar4;
  int *piVar5;
  uint uVar6;
  undefined8 uVar7;
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  int local_18;
  int local_c [3];
  
                    /* 0x12d1  35  sum_all */
  piVar4 = local_c;
  if ((int)param_1 < 1) {
    return 0;
  }
  if (7 < param_1) {
    piVar5 = &local_18;
    if (&local_18 < piVar4 + param_1) {
      piVar5 = local_c + -2;
    }
    if (&local_18 >= piVar4 + param_1 || piVar5 <= piVar4) {
      auVar8 = (undefined1  [16])0x0;
      uVar6 = param_1 & 0x7ffffffc;
      piVar5 = piVar4 + uVar6;
      uVar2 = uVar6;
      do {
        auVar9._8_8_ = CONCAT44(piVar4,piVar4);
        auVar9._0_8_ = CONCAT44(piVar4,piVar4);
        piVar4 = piVar4 + 4;
        auVar9 = VectorAdd(auVar9,ZEXT816(0xc00000000) << 0x40,4);
        uVar2 = uVar2 - 4;
        auVar8 = VectorAdd(*auVar9._0_4_,auVar8,4);
      } while (uVar2 != 0);
      uVar7 = VectorAdd(auVar8._0_8_,auVar8._8_8_,4);
      iVar3 = (int)uVar7 + (int)((ulonglong)uVar7 >> 0x20);
      piVar4 = piVar5;
      if (param_1 == uVar6) {
        return iVar3;
      }
      goto LAB_10001360;
    }
  }
  uVar6 = 0;
  iVar3 = 0;
LAB_10001360:
  iVar1 = param_1 - uVar6;
  do {
    iVar1 = iVar1 + -1;
    iVar3 = iVar3 + *piVar4;
    piVar4 = piVar4 + 1;
  } while (iVar1 != 0);
  return iVar3;
}

