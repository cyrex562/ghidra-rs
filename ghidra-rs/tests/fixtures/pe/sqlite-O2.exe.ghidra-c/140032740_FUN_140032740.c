
uint FUN_140032740(longlong *param_1,int param_2,undefined8 param_3,longlong *param_4)

{
  int iVar1;
  longlong lVar2;
  longlong *plVar3;
  longlong *plVar4;
  int *piVar5;
  code *pcVar6;
  int iVar7;
  uint uVar8;
  uint uVar9;
  ulonglong uVar10;
  uint uVar11;
  undefined8 uVar12;
  uint uVar13;
  longlong lVar14;
  ulonglong uVar15;
  longlong lVar16;
  
  lVar2 = *param_1;
  iVar1 = (int)param_1[9];
  uVar13 = iVar1 - 1;
  iVar7 = *(int *)(lVar2 + 0x28);
  if (iVar7 < 1) {
    *(int *)(lVar2 + 0x2ec) = *(int *)(lVar2 + 0x2ec) + -1;
    *(undefined4 *)(param_1 + 9) = 0;
  }
  else {
    uVar9 = 0;
    lVar14 = 8;
    lVar16 = 0;
    do {
      plVar3 = *(longlong **)(*(longlong *)(lVar2 + 0x20) + lVar14);
      if (plVar3 != (longlong *)0x0) {
        if (param_2 == 2) {
          uVar10 = FUN_1400329d0(plVar3,2,(ulonglong)uVar13,param_4);
          uVar8 = (uint)uVar10;
          if (uVar8 == 0) goto LAB_1400327d3;
        }
        else {
LAB_1400327d3:
          uVar8 = 0;
          if ((char)plVar3[2] == '\x02') {
            plVar4 = (longlong *)plVar3[1];
            plVar4[1] = *plVar3;
            uVar12 = 1;
            uVar15 = (ulonglong)uVar13;
            uVar10 = FUN_140026f50(*plVar4,1,uVar13);
            uVar8 = (uint)uVar10;
            if (uVar8 == 0) {
              if ((iVar1 < 1) && ((*(byte *)(plVar4 + 5) & 0x10) != 0)) {
                *(undefined4 *)(plVar4 + 8) = 0;
              }
              uVar8 = FUN_14002ada0((longlong)plVar4,uVar12,uVar15,param_4);
              uVar11 = *(uint *)(*(longlong *)(plVar4[3] + 0x50) + 0x1c);
              uVar11 = uVar11 >> 0x18 | (uVar11 & 0xff0000) >> 8 | (uVar11 & 0xff00) << 8 |
                       uVar11 << 0x18;
              if (uVar11 == 0) {
                uVar11 = *(uint *)(*plVar4 + 0x20);
              }
              *(uint *)(plVar4 + 8) = uVar11;
            }
          }
        }
        if (uVar9 == 0) {
          uVar9 = uVar8;
        }
        iVar7 = *(int *)(lVar2 + 0x28);
      }
      lVar16 = lVar16 + 1;
      lVar14 = lVar14 + 0x20;
    } while (lVar16 < iVar7);
    *(int *)(lVar2 + 0x2ec) = *(int *)(lVar2 + 0x2ec) + -1;
    *(undefined4 *)(param_1 + 9) = 0;
    if (uVar9 != 0) goto joined_r0x0001400329be;
  }
  if ((param_2 == 2) && (*(longlong *)(lVar2 + 0x240) != 0)) {
    lVar14 = 0;
    do {
      if (*(int *)(lVar2 + 0x21c) <= lVar14) goto LAB_140032902;
      plVar3 = *(longlong **)(*(longlong *)(lVar2 + 0x240) + lVar14 * 8);
      uVar9 = 0;
      if ((plVar3[2] != 0) && (piVar5 = *(int **)plVar3[1], 1 < *piVar5)) {
        *(int *)(plVar3 + 3) = (int)plVar3[3] + 1;
        pcVar6 = *(code **)(piVar5 + 0x2c);
        uVar9 = 0;
        if ((pcVar6 != (code *)0x0) && (iVar1 <= (int)plVar3[4])) {
          uVar9 = (*pcVar6)(plVar3[2],uVar13);
        }
        FUN_140030100(plVar3);
      }
      lVar14 = lVar14 + 1;
    } while (uVar9 == 0);
  }
  else {
LAB_140032902:
    if (*(longlong *)(lVar2 + 0x240) == 0) {
      uVar9 = 0;
    }
    else {
      lVar14 = 0;
      do {
        if (*(int *)(lVar2 + 0x21c) <= lVar14) {
          uVar9 = 0;
          break;
        }
        plVar3 = *(longlong **)(*(longlong *)(lVar2 + 0x240) + lVar14 * 8);
        uVar9 = 0;
        if ((plVar3[2] != 0) && (piVar5 = *(int **)plVar3[1], 1 < *piVar5)) {
          *(int *)(plVar3 + 3) = (int)plVar3[3] + 1;
          pcVar6 = *(code **)(piVar5 + 0x2a);
          uVar9 = 0;
          if ((pcVar6 != (code *)0x0) && (iVar1 <= (int)plVar3[4])) {
            uVar9 = (*pcVar6)(plVar3[2],uVar13);
          }
          FUN_140030100(plVar3);
        }
        lVar14 = lVar14 + 1;
      } while (uVar9 == 0);
    }
  }
joined_r0x0001400329be:
  if (param_2 == 2) {
    lVar14 = param_1[0xd];
    *(longlong *)(lVar2 + 0x2f0) = param_1[0xc];
    *(longlong *)(lVar2 + 0x2f8) = lVar14;
  }
  return uVar9;
}

