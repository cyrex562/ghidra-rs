
int FUN_1400170a0(longlong param_1,undefined8 param_2,ulonglong param_3,longlong *param_4)

{
  uint uVar1;
  int iVar2;
  longlong lVar3;
  longlong *plVar4;
  undefined8 *puVar5;
  bool bVar6;
  int iVar7;
  undefined8 *puVar8;
  ulonglong uVar9;
  int iVar10;
  longlong lVar11;
  
  uVar1 = *(uint *)(param_1 + 0x28);
  if (0 < (int)uVar1) {
    lVar3 = *(longlong *)(param_1 + 0x20);
    if (uVar1 == 1) {
      uVar9 = 0;
    }
    else {
      param_3 = (ulonglong)(uVar1 & 0x7ffffffe);
      param_4 = (longlong *)(lVar3 + 0x28);
      uVar9 = 0;
      do {
        puVar8 = (undefined8 *)param_4[-4];
        if (puVar8 != (undefined8 *)0x0) {
          *(undefined8 *)(puVar8[1] + 8) = *puVar8;
        }
        puVar8 = (undefined8 *)*param_4;
        if (puVar8 != (undefined8 *)0x0) {
          *(undefined8 *)(puVar8[1] + 8) = *puVar8;
        }
        uVar9 = uVar9 + 2;
        param_4 = param_4 + 8;
      } while (param_3 != uVar9);
      if ((uVar1 & 1) == 0) goto LAB_140017134;
    }
    puVar8 = *(undefined8 **)(lVar3 + 8 + uVar9 * 0x20);
    if (puVar8 != (undefined8 *)0x0) {
      *(undefined8 *)(puVar8[1] + 8) = *puVar8;
    }
  }
LAB_140017134:
  bVar6 = false;
  lVar3 = 0;
  do {
    lVar11 = lVar3;
    iVar2 = *(int *)(param_1 + 0x28);
    if (iVar2 <= lVar11) {
      iVar7 = 0;
      break;
    }
    lVar3 = *(longlong *)(*(longlong *)(param_1 + 0x20) + 8 + lVar11 * 0x20);
    iVar7 = 0;
    if ((lVar3 != 0) && (*(char *)(lVar3 + 0x10) == '\x02')) {
      plVar4 = (longlong *)**(undefined8 **)(lVar3 + 8);
      iVar7 = (int)plVar4[6];
      if (*(char *)((longlong)plVar4 + 0x13) == '\0') {
        puVar8 = (undefined8 *)FUN_140028530((longlong *)plVar4[0x23]);
        param_3 = CONCAT71((int7)(param_3 >> 8),puVar8 != (undefined8 *)0x0 && iVar7 == 0);
        if (puVar8 != (undefined8 *)0x0 && iVar7 == 0) {
          do {
            puVar5 = (undefined8 *)puVar8[4];
            iVar7 = 0;
            if (*(short *)((longlong)puVar8 + 0x36) == 0) {
              uVar9 = FUN_140022450(plVar4,puVar8,param_3,param_4);
              iVar7 = (int)uVar9;
            }
          } while ((iVar7 == 0) && (puVar8 = puVar5, puVar5 != (undefined8 *)0x0));
        }
      }
      if (iVar7 == 5) {
        bVar6 = true;
        iVar7 = 0;
      }
    }
    lVar3 = lVar11 + 1;
  } while (iVar7 == 0);
  iVar10 = 5;
  if (!bVar6) {
    iVar10 = iVar7;
  }
  if (lVar11 < iVar2) {
    iVar10 = iVar7;
  }
  return iVar10;
}

