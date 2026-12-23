
undefined8 FUN_140025a30(longlong param_1,uint *param_2,uint *param_3,uint *param_4,uint *param_5)

{
  uint *puVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  undefined8 uVar5;
  uint uVar6;
  int iVar7;
  uint uVar8;
  uint uVar9;
  uint *puVar10;
  
  uVar5 = 0;
  if (*(longlong *)(param_1 + 0x68) == *(longlong *)(param_5 + 2)) {
    uVar9 = *param_5;
    uVar9 = uVar9 >> 0x18 | (uVar9 & 0xff0000) >> 8 | (uVar9 & 0xff00) << 8 | uVar9 << 0x18;
    if (uVar9 != 0) {
      iVar2 = *(int *)(param_1 + 100);
      iVar7 = *(int *)(param_1 + 0x60) + iVar2;
      if (*(char *)(param_1 + 0x55) == '\0') {
        uVar8 = iVar7 + *param_5;
        uVar6 = iVar2 + param_5[1] + uVar8;
        *(uint *)(param_1 + 0x60) = uVar8;
        *(uint *)(param_1 + 100) = uVar6;
        puVar10 = (uint *)((longlong)*(int *)(param_1 + 0x38) + (longlong)param_4);
        do {
          uVar8 = uVar8 + uVar6 + *param_4;
          puVar1 = param_4 + 1;
          param_4 = param_4 + 2;
          uVar6 = uVar6 + *puVar1 + uVar8;
        } while (param_4 < puVar10);
      }
      else {
        uVar6 = *param_5;
        uVar3 = param_5[1];
        uVar8 = iVar7 + (uVar6 >> 0x18 | (uVar6 & 0xff0000) >> 8 | (uVar6 & 0xff00) << 8 |
                        uVar6 << 0x18);
        uVar6 = (uVar3 >> 0x18 | (uVar3 & 0xff0000) >> 8 | (uVar3 & 0xff00) << 8 | uVar3 << 0x18) +
                iVar2 + uVar8;
        *(uint *)(param_1 + 0x60) = uVar8;
        *(uint *)(param_1 + 100) = uVar6;
        puVar10 = (uint *)((longlong)*(int *)(param_1 + 0x38) + (longlong)param_4);
        do {
          uVar3 = *param_4;
          uVar4 = param_4[1];
          uVar8 = uVar8 + uVar6 +
                  (uVar3 >> 0x18 | (uVar3 & 0xff0000) >> 8 | (uVar3 & 0xff00) << 8 | uVar3 << 0x18);
          uVar6 = (uVar4 >> 0x18 | (uVar4 & 0xff0000) >> 8 | (uVar4 & 0xff00) << 8 | uVar4 << 0x18)
                  + uVar6 + uVar8;
          param_4 = param_4 + 2;
        } while (param_4 < puVar10);
      }
      *(uint *)(param_1 + 0x60) = uVar8;
      *(uint *)(param_1 + 100) = uVar6;
      uVar3 = param_5[4];
      if ((uVar8 == (uVar3 >> 0x18 | (uVar3 & 0xff0000) >> 8 | (uVar3 & 0xff00) << 8 | uVar3 << 0x18
                    )) &&
         (uVar8 = param_5[5],
         uVar6 == (uVar8 >> 0x18 | (uVar8 & 0xff0000) >> 8 | (uVar8 & 0xff00) << 8 | uVar8 << 0x18))
         ) {
        *param_2 = uVar9;
        uVar9 = param_5[1];
        *param_3 = uVar9 >> 0x18 | (uVar9 & 0xff0000) >> 8 | (uVar9 & 0xff00) << 8 | uVar9 << 0x18;
        uVar5 = 1;
      }
    }
  }
  return uVar5;
}

