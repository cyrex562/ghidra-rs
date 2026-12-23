
undefined8 FUN_100030a4(uint param_1,uint param_2,uint param_3,uint param_4,uint *param_5)

{
  code *pcVar1;
  longlong lVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  uint uVar6;
  int iVar7;
  int iVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  bool bVar12;
  
  if (param_4 < param_2 || param_2 - param_4 < (uint)(param_3 <= param_1)) {
    if (param_4 == 0) {
      if (param_2 < param_3) {
        iVar5 = LZCOUNT(param_3);
        if (iVar5 != 0) {
          param_3 = param_3 << iVar5;
          param_2 = param_2 << iVar5 | param_1 >> (-iVar5 & 0x1fU);
          param_1 = param_1 << iVar5;
        }
        uVar6 = param_3 >> 0x10;
        if (uVar6 == 0) goto LAB_10003376;
        uVar9 = FUN_10002f0e(uVar6,param_2);
        uVar3 = param_2 - uVar9 * uVar6;
        do {
          if ((uVar9 >> 0x10 == 0) &&
             (uVar9 * (param_3 & 0xffff) <= (param_1 >> 0x10 | uVar3 << 0x10))) break;
          uVar3 = uVar3 + uVar6;
          uVar9 = uVar9 - 1;
        } while (uVar3 >> 0x10 == 0);
        if (uVar6 == 0) goto LAB_10003376;
        iVar7 = (param_1 >> 0x10 | param_2 << 0x10) - uVar9 * param_3;
        uVar3 = FUN_10002f0e(uVar6,iVar7);
        uVar10 = iVar7 - uVar3 * uVar6;
        do {
          if ((uVar3 >> 0x10 == 0) &&
             (uVar3 * (param_3 & 0xffff) <= (param_1 & 0xffff | uVar10 << 0x10))) break;
          uVar10 = uVar10 + uVar6;
          uVar3 = uVar3 - 1;
        } while (uVar10 < 0x10000);
        uVar6 = (param_1 & 0xffff | iVar7 * 0x10000) - uVar3 * param_3 >> iVar5;
        iVar5 = 0;
      }
      else {
        if (param_3 == 0) goto LAB_10003376;
        iVar5 = FUN_10002f0e(param_3,param_2);
        uVar3 = param_2 - iVar5 * param_3;
        iVar7 = LZCOUNT(param_3);
        if (iVar7 != 0) {
          param_3 = param_3 << iVar7;
          uVar3 = uVar3 << iVar7 | param_1 >> (-iVar7 & 0x1fU);
          param_1 = param_1 << iVar7;
        }
        uVar6 = param_3 >> 0x10;
        if (uVar6 == 0) goto LAB_10003376;
        uVar9 = FUN_10002f0e(uVar6,uVar3);
        uVar10 = uVar3 - uVar9 * uVar6;
        do {
          if ((uVar9 >> 0x10 == 0) &&
             (uVar9 * (param_3 & 0xffff) <= (param_1 >> 0x10 | uVar10 << 0x10))) break;
          uVar10 = uVar10 + uVar6;
          uVar9 = uVar9 - 1;
        } while (uVar10 >> 0x10 == 0);
        if (uVar6 == 0) goto LAB_10003376;
        iVar8 = (param_1 >> 0x10 | uVar3 << 0x10) - uVar9 * param_3;
        uVar3 = FUN_10002f0e(uVar6,iVar8);
        uVar10 = iVar8 - uVar3 * uVar6;
        do {
          if ((uVar3 >> 0x10 == 0) &&
             (uVar3 * (param_3 & 0xffff) <= (param_1 & 0xffff | uVar10 << 0x10))) break;
          uVar10 = uVar10 + uVar6;
          uVar3 = uVar3 - 1;
        } while (uVar10 < 0x10000);
        uVar6 = (param_1 & 0xffff | iVar8 * 0x10000) - uVar3 * param_3 >> iVar7;
      }
      uVar3 = uVar3 + uVar9 * 0x10000;
      if (param_5 != (uint *)0x0) {
        *param_5 = uVar6;
        param_5[1] = 0;
      }
      goto LAB_100030c8;
    }
    iVar5 = LZCOUNT(param_4);
    if (iVar5 == 0) {
      if (param_5 != (uint *)0x0) {
        *param_5 = param_1 - param_3;
        param_5[1] = (param_2 - param_4) - (uint)(param_1 < param_3);
      }
      iVar5 = 0;
      uVar3 = 1;
      goto LAB_100030c8;
    }
    uVar6 = -iVar5 & 0x1f;
    uVar11 = param_1 >> uVar6 | param_2 << iVar5;
    uVar9 = param_3 >> uVar6 | param_4 << iVar5;
    uVar3 = LZCOUNT(uVar9);
    uVar10 = param_2 >> uVar6;
    uVar6 = uVar3 & 0x1f;
    if (uVar6 != 0) {
      uVar9 = uVar9 << uVar6;
      uVar10 = uVar10 << uVar6 | uVar11 >> (-uVar3 & 0x1f);
      uVar11 = uVar11 << uVar6;
    }
    uVar6 = uVar9 >> 0x10;
    if (uVar6 == 0) {
LAB_10003376:
                    /* WARNING: Does not return */
      pcVar1 = (code *)software_udf(0xf9,0x10003376);
      (*pcVar1)();
    }
    uVar4 = FUN_10002f0e(uVar6,uVar10);
    uVar3 = uVar10 - uVar4 * uVar6;
    do {
      if ((uVar4 >> 0x10 == 0) && (uVar4 * (uVar9 & 0xffff) <= (uVar11 >> 0x10 | uVar3 << 0x10)))
      break;
      uVar3 = uVar3 + uVar6;
      uVar4 = uVar4 - 1;
    } while (uVar3 >> 0x10 == 0);
    if (uVar6 == 0) goto LAB_10003376;
    iVar5 = (uVar11 >> 0x10 | uVar10 << 0x10) - uVar4 * uVar9;
    uVar3 = FUN_10002f0e(uVar6,iVar5);
    uVar10 = iVar5 - uVar3 * uVar6;
    do {
      if ((uVar3 >> 0x10 == 0) && (uVar3 * (uVar9 & 0xffff) <= (uVar11 & 0xffff | uVar10 << 0x10)))
      break;
      uVar10 = uVar10 + uVar6;
      uVar3 = uVar3 - 1;
    } while (uVar10 < 0x10000);
    uVar3 = uVar3 + uVar4 * 0x10000;
    uVar9 = (uint)((ulonglong)param_3 * (ulonglong)uVar3);
    lVar2 = (ulonglong)param_4 * (ulonglong)uVar3 + ((ulonglong)param_3 * (ulonglong)uVar3 >> 0x20);
    uVar6 = (uint)lVar2;
    if ((((int)((ulonglong)lVar2 >> 0x20) != 0) || (param_2 < uVar6)) ||
       ((uVar6 == param_2 && (param_1 < uVar9)))) {
      bVar12 = param_3 <= uVar9;
      uVar9 = uVar9 - param_3;
      uVar3 = uVar3 - 1;
      uVar6 = uVar6 - ((bVar12 ^ 1) + param_4);
    }
    if (param_5 != (uint *)0x0) {
      *param_5 = param_1 - uVar9;
      param_5[1] = (param_2 - uVar6) - (uVar9 <= param_1 ^ 1);
    }
  }
  else {
    if (param_5 != (uint *)0x0) {
      *param_5 = param_1;
      param_5[1] = param_2;
    }
    uVar3 = 0;
  }
  iVar5 = 0;
LAB_100030c8:
  return CONCAT44(iVar5,uVar3);
}

