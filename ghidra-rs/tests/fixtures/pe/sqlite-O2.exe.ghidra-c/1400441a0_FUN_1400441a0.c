
undefined8 FUN_1400441a0(longlong *param_1,undefined8 param_2,longlong *param_3)

{
  undefined1 uVar1;
  int iVar2;
  longlong *plVar3;
  byte *pbVar4;
  ulonglong uVar5;
  longlong lVar6;
  byte *pbVar7;
  longlong *plVar8;
  char *pcVar9;
  longlong lVar10;
  longlong *plVar11;
  byte bVar12;
  uint uVar13;
  byte *pbVar14;
  longlong *local_38;
  
  plVar3 = (longlong *)*param_1;
  lVar6 = param_1[2];
  *(uint *)((longlong)plVar3 + 0x2c) = *(uint *)((longlong)plVar3 + 0x2c) | 0x40;
  if (param_3 == (longlong *)0x0) {
    return 0;
  }
  *(int *)((longlong)param_1 + 0x1c) = *(int *)((longlong)param_1 + 0x1c) + 1;
  if (*(char *)((longlong)plVar3 + 99) != '\0') {
    FUN_14004e880(param_1,param_3,(char *)0x0);
    return 1;
  }
  pbVar14 = (byte *)param_3[3];
  if (pbVar14 == (byte *)0x0) {
LAB_1400442c2:
    pcVar9 = (char *)0x0;
  }
  else {
    pbVar4 = (byte *)param_3[4];
    if (pbVar4 == (byte *)0x0) {
      pbVar7 = (byte *)param_3[1];
      if (pbVar7 == (byte *)0x0) goto LAB_1400442c2;
    }
    else {
      if (((*pbVar4 & 0xdf) == 0x43) && ((pbVar4[1] & 0xdf) == 0x52)) {
        uVar1 = *(undefined1 *)((longlong)plVar3 + 0xc4);
        *(char *)((longlong)plVar3 + 0xc4) = (char)lVar6;
        bVar12 = *pbVar14;
        if ((byte)(bVar12 - 0x30) < 10) {
          uVar5 = 0;
          do {
            pbVar14 = pbVar14 + 1;
            uVar5 = ((ulonglong)bVar12 + uVar5 * 10) - 0x30;
            if (0x100000000 < uVar5) goto LAB_1400443c0;
            bVar12 = *pbVar14;
          } while (0xf5 < (byte)(bVar12 - 0x3a));
          uVar13 = 0;
          if (bVar12 == 0) {
            uVar13 = (uint)uVar5;
          }
          *(uint *)(plVar3 + 0x18) = uVar13;
          if ((bVar12 == 0) &&
             (((uint)uVar5 <= *(uint *)(param_1 + 4) || (*(uint *)(param_1 + 4) == 0))))
          goto LAB_1400443f1;
        }
        else {
LAB_1400443c0:
          *(undefined4 *)(plVar3 + 0x18) = 0;
        }
        if (DAT_14011ca31 != '\0') {
          FUN_14004e880(param_1,param_3,"invalid rootpage");
        }
LAB_1400443f1:
        *(byte *)(plVar3 + 0x19) = *(byte *)(plVar3 + 0x19) & 0xfe;
        plVar3[0x1a] = (longlong)param_3;
        local_38 = (longlong *)0x0;
        plVar8 = (longlong *)param_3[4];
        pcVar9 = (char *)0xffffffff;
        plVar11 = (longlong *)0x0;
        FUN_14004e9c0(plVar3,plVar8,(longlong **)0xffffffff,(longlong *)0x0,0,&local_38,
                      (longlong *)0x0);
        lVar6 = plVar3[10];
        iVar2 = (int)lVar6;
        *(undefined1 *)((longlong)plVar3 + 0xc4) = uVar1;
        if ((iVar2 != 0) && ((*(byte *)(plVar3 + 0x19) & 1) == 0)) {
          if (*(int *)((longlong)param_1 + 0x14) < iVar2) {
            *(int *)((longlong)param_1 + 0x14) = iVar2;
          }
          if (iVar2 != 9) {
            if (iVar2 == 7) {
              FUN_14000e210((longlong)plVar3);
            }
            else if ((char)lVar6 != '\x06') {
              pcVar9 = FUN_140013c40((longlong)plVar3,plVar8,pcVar9,plVar11);
              FUN_14004e880(param_1,param_3,pcVar9);
              plVar8 = param_3;
            }
          }
        }
        plVar3[0x1a] = (longlong)&PTR_DAT_14011cc30;
        FUN_140009ec0(local_38,plVar8,(double)pcVar9,plVar11);
        return 0;
      }
      pbVar7 = (byte *)param_3[1];
      if (pbVar7 == (byte *)0x0 || *pbVar4 != 0) goto LAB_1400442c2;
    }
    lVar6 = FUN_14004f0d0((longlong)plVar3,pbVar7,
                          *(longlong *)(plVar3[4] + (longlong)(int)lVar6 * 0x20));
    if (lVar6 == 0) {
      pcVar9 = "orphan index";
    }
    else {
      bVar12 = *pbVar14;
      if ((byte)(bVar12 - 0x30) < 10) {
        uVar5 = 0;
        do {
          pbVar14 = pbVar14 + 1;
          uVar5 = ((ulonglong)bVar12 + uVar5 * 10) - 0x30;
          if (0x100000000 < uVar5) goto LAB_14004436f;
          bVar12 = *pbVar14;
        } while (0xf5 < (byte)(bVar12 - 0x3a));
        uVar13 = 0;
        if (bVar12 == 0) {
          uVar13 = (uint)uVar5;
        }
        *(uint *)(lVar6 + 0x58) = uVar13;
        if (((bVar12 == 0) && (1 < uVar13)) && ((uint)uVar5 <= *(uint *)(param_1 + 4))) {
          lVar10 = *(longlong *)(*(longlong *)(lVar6 + 0x18) + 0x10);
          while( true ) {
            if (lVar10 == 0) {
              return 0;
            }
            if ((lVar10 != lVar6) && (*(uint *)(lVar10 + 0x58) == uVar13)) break;
            lVar10 = *(longlong *)(lVar10 + 0x28);
          }
        }
      }
      else {
LAB_14004436f:
        *(undefined4 *)(lVar6 + 0x58) = 0;
      }
      if (DAT_14011ca31 == '\0') {
        return 0;
      }
      pcVar9 = "invalid rootpage";
    }
  }
  FUN_14004e880(param_1,param_3,pcVar9);
  return 0;
}

