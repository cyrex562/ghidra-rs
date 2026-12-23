
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 FUN_140021d10(longlong param_1,uint *param_2,uint param_3)

{
  int *piVar1;
  longlong lVar2;
  ulonglong *puVar3;
  int iVar4;
  undefined4 uVar5;
  code *pcVar6;
  undefined8 uVar7;
  ulonglong *puVar8;
  longlong lVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  uint uVar12;
  ulonglong uVar13;
  code *pcVar14;
  longlong local_48;
  
  uVar12 = *param_2;
  uVar13 = (ulonglong)uVar12;
  if ((((*(char *)(param_1 + 0x13) == '\0') || (*(int *)(param_1 + 0x20) == 0)) &&
      (uVar12 != 0 && *(int *)(*(longlong *)(param_1 + 0x118) + 0x18) == 0)) &&
     (uVar12 != *(uint *)(param_1 + 0xc0))) {
    local_48 = 0;
    if (((*(char *)(param_1 + 0x15) == '\0') || (**(longlong **)(param_1 + 0x48) == 0)) ||
       (uVar7 = (**(code **)(**(longlong **)(param_1 + 0x48) + 0x30))(), (int)uVar7 == 0)) {
      puVar8 = FUN_1400298a0(uVar12 + 8);
      uVar7 = 7;
      if (puVar8 != (ulonglong *)0x0) {
        *(undefined8 *)((longlong)puVar8 + uVar13) = 0;
        *(int *)(param_1 + 0x84) = *(int *)(param_1 + 0x84) + 1;
        for (lVar2 = *(longlong *)(param_1 + 0x70); lVar2 != 0; lVar2 = *(longlong *)(lVar2 + 0x40))
        {
          *(undefined4 *)(lVar2 + 0x18) = 1;
        }
        FUN_140028b40(*(undefined8 **)(param_1 + 0x118),0);
        lVar2 = *(longlong *)(param_1 + 0x118);
        if (*(int *)(lVar2 + 0x24) != 0) {
          lVar9 = (*DAT_14011caf0)(uVar12,*(int *)(lVar2 + 0x28) + 0x48,
                                   *(undefined1 *)(lVar2 + 0x2c));
          if (lVar9 == 0) {
            if ((puVar8 < DAT_14011eb00) || (DAT_14011eb08 <= puVar8)) {
              iVar4 = (*DAT_14011ca60)(puVar8);
              _DAT_14011e7b0 = _DAT_14011e7b0 - iVar4;
              if (DAT_14011ca28 != 0) {
                iVar4 = (*DAT_14011ca60)(puVar8);
                DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
                DAT_14011e7e8 = DAT_14011e7e8 + -1;
              }
              (*DAT_14011ca50)(puVar8);
            }
            else {
              DAT_14011e7a8 = DAT_14011e7a8 + -1;
              *puVar8 = (ulonglong)DAT_14011eb18;
              DAT_14011eb20 = DAT_14011eb20 + 1;
              DAT_14011eb24 = (uint)(DAT_14011eb20 < DAT_14011eafc);
              DAT_14011eb18 = puVar8;
            }
            uVar7 = 7;
            goto LAB_140021f7d;
          }
          uVar11 = (ulonglong)*(int *)(lVar2 + 0x1c);
          if ((longlong)uVar11 < 0) {
            uVar11 = uVar11 * -0x400;
            uVar10 = (longlong)*(int *)(lVar2 + 0x28) + (longlong)*(int *)(lVar2 + 0x24);
            if ((uVar11 | uVar10) >> 0x20 == 0) {
              uVar10 = (uVar11 & 0xffffffff) / (uVar10 & 0xffffffff);
            }
            else {
              uVar10 = (longlong)uVar11 / (longlong)uVar10;
            }
            uVar11 = 1000000000;
            if ((longlong)uVar10 < 1000000000) {
              uVar11 = uVar10;
            }
          }
          (*DAT_14011caf8)(lVar9,uVar11);
          if (*(longlong *)(lVar2 + 0x40) != 0) {
            (*DAT_14011cb28)();
          }
          *(longlong *)(lVar2 + 0x40) = lVar9;
          *(uint *)(lVar2 + 0x24) = uVar12;
        }
        puVar3 = *(ulonglong **)(param_1 + 0x110);
        if (puVar3 != (ulonglong *)0x0) {
          if ((puVar3 < DAT_14011eb00) || (DAT_14011eb08 <= puVar3)) {
            iVar4 = (*DAT_14011ca60)(puVar3);
            _DAT_14011e7b0 = _DAT_14011e7b0 - iVar4;
            if (DAT_14011ca28 != 0) {
              iVar4 = (*DAT_14011ca60)(puVar3);
              DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
              DAT_14011e7e8 = DAT_14011e7e8 + -1;
            }
            (*DAT_14011ca50)(puVar3);
          }
          else {
            DAT_14011e7a8 = DAT_14011e7a8 + -1;
            *puVar3 = (ulonglong)DAT_14011eb18;
            DAT_14011eb20 = DAT_14011eb20 + 1;
            DAT_14011eb24 = (uint)(DAT_14011eb20 < DAT_14011eafc);
            DAT_14011eb18 = puVar3;
          }
        }
        *(ulonglong **)(param_1 + 0x110) = puVar8;
        uVar11 = (local_48 + uVar13) - 1;
        if (uVar11 >> 0x20 == 0) {
          uVar5 = (undefined4)((uVar11 & 0xffffffff) / (ulonglong)uVar12);
        }
        else {
          uVar5 = (undefined4)((longlong)uVar11 / (longlong)uVar13);
        }
        *(undefined4 *)(param_1 + 0x20) = uVar5;
        *(ulonglong *)(param_1 + 0xc0) = uVar13;
        goto LAB_140021d62;
      }
    }
LAB_140021f7d:
    *param_2 = *(uint *)(param_1 + 0xc0);
  }
  else {
    uVar12 = *(uint *)(param_1 + 0xc0);
LAB_140021d62:
    *param_2 = uVar12;
    if ((int)param_3 < 0) {
      param_3 = (uint)*(ushort *)(param_1 + 0xb2);
    }
    *(short *)(param_1 + 0xb2) = (short)param_3;
    piVar1 = (int *)**(undefined8 **)(param_1 + 0x48);
    uVar7 = 0;
    if ((piVar1 != (int *)0x0) && (2 < *piVar1)) {
      local_48 = *(longlong *)(param_1 + 0xa0);
      *(bool *)(param_1 + 0x1b) = 0 < local_48;
      pcVar14 = FUN_140026150;
      if (0 < local_48) {
        pcVar14 = FUN_140025ef0;
      }
      pcVar6 = FUN_140025ee0;
      if (*(int *)(param_1 + 0x30) == 0) {
        pcVar6 = pcVar14;
      }
      *(code **)(param_1 + 0x108) = pcVar6;
      (**(code **)(piVar1 + 0x14))(*(undefined8 **)(param_1 + 0x48),0x12,&local_48);
      uVar7 = 0;
    }
  }
  return uVar7;
}

