
undefined8 walDecodeFrame(long param_1,uint *param_2,uint *param_3,uint *param_4,uint *param_5)

{
  int iVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint *puVar6;
  uint *puVar7;
  uint uVar8;
  uint uVar9;
  
  if ((*(long *)(param_1 + 0x68) == *(long *)(param_5 + 2)) &&
     (uVar3 = (*param_5 & 0xff00ff00) >> 8 | (*param_5 & 0xff00ff) << 8,
     uVar3 = uVar3 >> 0x10 | uVar3 << 0x10, uVar3 != 0)) {
    iVar2 = *(int *)(param_1 + 100);
    iVar1 = *(int *)(param_1 + 0x60) + iVar2;
    if (*(char *)(param_1 + 0x55) == '\0') {
      uVar8 = iVar1 + *param_5;
      uVar9 = param_5[1] + iVar2 + uVar8;
      *(uint *)(param_1 + 0x60) = uVar8;
      *(uint *)(param_1 + 100) = uVar9;
      puVar7 = param_4;
      do {
        puVar6 = puVar7 + 2;
        uVar8 = uVar8 + uVar9 + *puVar7;
        uVar9 = puVar7[1] + uVar9 + uVar8;
        puVar7 = puVar6;
      } while (puVar6 < (uint *)((long)param_4 + (long)*(int *)(param_1 + 0x38)));
    }
    else {
      uVar8 = (*param_5 & 0xff00ff00) >> 8 | (*param_5 & 0xff00ff) << 8;
      uVar9 = (param_5[1] & 0xff00ff00) >> 8 | (param_5[1] & 0xff00ff) << 8;
      uVar8 = iVar1 + (uVar8 >> 0x10 | uVar8 << 0x10);
      uVar9 = (uVar9 >> 0x10 | uVar9 << 0x10) + iVar2 + uVar8;
      *(uint *)(param_1 + 0x60) = uVar8;
      *(uint *)(param_1 + 100) = uVar9;
      puVar7 = param_4;
      do {
        puVar6 = puVar7 + 2;
        uVar4 = (*puVar7 & 0xff00ff00) >> 8 | (*puVar7 & 0xff00ff) << 8;
        uVar5 = (puVar7[1] & 0xff00ff00) >> 8 | (puVar7[1] & 0xff00ff) << 8;
        uVar8 = uVar8 + uVar9 + (uVar4 >> 0x10 | uVar4 << 0x10);
        uVar9 = (uVar5 >> 0x10 | uVar5 << 0x10) + uVar9 + uVar8;
        puVar7 = puVar6;
      } while (puVar6 < (uint *)((long)param_4 + (long)*(int *)(param_1 + 0x38)));
    }
    *(uint *)(param_1 + 0x60) = uVar8;
    *(uint *)(param_1 + 100) = uVar9;
    uVar4 = (param_5[4] & 0xff00ff00) >> 8 | (param_5[4] & 0xff00ff) << 8;
    if ((uVar8 == (uVar4 >> 0x10 | uVar4 << 0x10)) &&
       (uVar8 = (param_5[5] & 0xff00ff00) >> 8 | (param_5[5] & 0xff00ff) << 8,
       uVar9 == (uVar8 >> 0x10 | uVar8 << 0x10))) {
      *param_2 = uVar3;
      uVar3 = (param_5[1] & 0xff00ff00) >> 8 | (param_5[1] & 0xff00ff) << 8;
      *param_3 = uVar3 >> 0x10 | uVar3 << 0x10;
      return 1;
    }
  }
  return 0;
}

