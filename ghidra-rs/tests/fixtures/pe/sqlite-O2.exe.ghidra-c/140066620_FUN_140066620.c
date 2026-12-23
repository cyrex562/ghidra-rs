
int * FUN_140066620(longlong *param_1,int *param_2,ulonglong *param_3,char *param_4)

{
  int *piVar1;
  byte bVar2;
  int iVar3;
  longlong lVar4;
  char cVar5;
  uint uVar6;
  char *pcVar7;
  longlong lVar8;
  longlong lVar9;
  uint uVar10;
  ulonglong uVar11;
  longlong lVar12;
  longlong *local_90;
  code *local_88;
  code *local_80;
  undefined8 local_78;
  undefined8 uStack_70;
  undefined8 local_68;
  longlong local_60;
  
  if (param_2 == (int *)0x0) {
    lVar9 = 0;
  }
  else {
    lVar9 = (longlong)*param_2;
  }
  lVar4 = *param_1;
  if ((param_3 == (ulonglong *)0x0) || (param_4 == (char *)0x0)) {
    if (param_4 == (char *)0x0) goto LAB_1400667fb;
  }
  else {
    cVar5 = *param_4;
    uVar10 = (uint)param_3[1];
    uVar11 = (ulonglong)uVar10;
    if (cVar5 != -0x77) {
      if (cVar5 == -0x51) {
        cVar5 = param_4[2];
      }
      pcVar7 = param_4;
      if (cVar5 == -0x50) {
LAB_14006669a:
        uVar6 = **(uint **)(pcVar7 + 0x20);
      }
      else {
        uVar6 = 1;
        if (cVar5 == -0x77) {
          pcVar7 = *(char **)(param_4 + 0x20);
          goto LAB_14006669a;
        }
      }
      if (uVar10 != uVar6) {
        FUN_1400117e0(param_1);
        goto LAB_14006679e;
      }
    }
    local_60 = lVar9;
    if (0 < (int)uVar10) {
      lVar9 = 0;
      lVar12 = 0;
      do {
        pcVar7 = FUN_1400a4220(param_1,param_4,(int)lVar9,(int)uVar11);
        if (pcVar7 != (char *)0x0) {
          if (param_2 == (int *)0x0) {
            param_2 = (int *)FUN_1400b0080(*param_1,pcVar7);
LAB_14006674b:
            if (param_2 == (int *)0x0) {
              param_2 = (int *)0x0;
              goto LAB_1400666f8;
            }
          }
          else {
            iVar3 = *param_2;
            lVar8 = (longlong)iVar3;
            if (param_2[1] <= iVar3) {
              param_2 = FUN_1400b0150(*param_1,param_2,pcVar7);
              goto LAB_14006674b;
            }
            *param_2 = iVar3 + 1;
            piVar1 = param_2 + lVar8 * 8 + 4;
            piVar1[0] = 0;
            piVar1[1] = 0;
            piVar1[2] = 0;
            piVar1[3] = 0;
            (param_2 + lVar8 * 8 + 8)[0] = 0;
            (param_2 + lVar8 * 8 + 8)[1] = 0;
            *(char **)(param_2 + lVar8 * 8 + 2) = pcVar7;
          }
          uVar11 = *param_3;
          *(undefined8 *)(param_2 + (longlong)*param_2 * 8 + -4) = *(undefined8 *)(uVar11 + lVar12);
          *(undefined8 *)(uVar11 + lVar12) = 0;
        }
LAB_1400666f8:
        lVar9 = lVar9 + 1;
        uVar10 = (uint)param_3[1];
        uVar11 = (ulonglong)(int)uVar10;
        lVar12 = lVar12 + 0x10;
      } while (lVar9 < (longlong)uVar11);
    }
    if (((*(char *)(lVar4 + 99) == '\0') && (*param_4 == -0x77)) && (param_2 != (int *)0x0)) {
      lVar9 = *(longlong *)(param_2 + local_60 * 8 + 2);
      *(char **)(lVar9 + 0x18) = param_4;
      *(uint *)(lVar9 + 0x2c) = uVar10;
      goto LAB_1400667fb;
    }
  }
LAB_14006679e:
  bVar2 = *(byte *)((longlong)param_1 + 0x10c);
  if (1 < bVar2) {
    local_78 = 0;
    uStack_70 = 0;
    local_68 = 0;
    local_88 = FUN_14008a290;
    local_80 = FUN_14008a300;
    *(undefined1 *)((longlong)param_1 + 0x10c) = 3;
    local_90 = param_1;
    FUN_14007c080((longlong)&local_90,(longlong)param_4);
    *(byte *)((longlong)param_1 + 0x10c) = bVar2;
  }
  FUN_14004fd70(*param_1,param_4);
LAB_1400667fb:
  FUN_1400509d0(lVar4,param_3);
  return param_2;
}

