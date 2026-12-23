
int * FUN_140061da0(longlong *param_1,int *param_2,longlong *param_3,longlong *param_4,
                   undefined8 *param_5,undefined8 *param_6,char *param_7,ulonglong *param_8)

{
  int iVar1;
  longlong lVar2;
  longlong lVar3;
  undefined8 *puVar4;
  int *piVar5;
  longlong *plVar6;
  byte *pbVar7;
  byte bVar8;
  ulonglong uVar9;
  int iVar10;
  byte bVar11;
  
  lVar2 = *param_1;
  if ((param_2 == (int *)0x0) && (param_7 != (char *)0x0 || param_8 != (ulonglong *)0x0)) {
    FUN_1400117e0(param_1);
LAB_140061e74:
    if (param_7 != (char *)0x0) {
      FUN_14004fd70(lVar2,param_7);
    }
    FUN_1400509d0(lVar2,param_8);
    if (param_6 != (undefined8 *)0x0) {
      FUN_140050200(lVar2,param_6,1);
    }
    return (int *)0x0;
  }
  piVar5 = FUN_140062800(param_1,param_2,param_3,param_4);
  if (piVar5 == (int *)0x0) goto LAB_140061e74;
  iVar1 = *piVar5;
  if ((1 < *(byte *)((longlong)param_1 + 0x10c)) &&
     (lVar3 = *(longlong *)(piVar5 + (longlong)iVar1 * 0x1c + -0x16), lVar3 != 0)) {
    if ((param_4 == (longlong *)0x0) || (*param_4 == 0)) {
      param_4 = param_3;
    }
    if (*(byte *)((longlong)param_1 + 0x10c) != 3) {
      if (*param_1 == 0) {
        plVar6 = (longlong *)FUN_140002c10(0x20);
      }
      else {
        plVar6 = FUN_14001cfd0(*param_1,0x20);
      }
      if (plVar6 != (longlong *)0x0) {
        plVar6[1] = 0;
        plVar6[2] = 0;
        plVar6[3] = 0;
        *plVar6 = lVar3;
        lVar3 = param_4[1];
        plVar6[1] = *param_4;
        plVar6[2] = lVar3;
        plVar6[3] = param_1[0x31];
        param_1[0x31] = (longlong)plVar6;
      }
    }
  }
  uVar9 = (ulonglong)*(uint *)(param_5 + 1);
  if (uVar9 == 0) goto code_r0x000140061e1d;
  puVar4 = (undefined8 *)*param_5;
  if (puVar4 == (undefined8 *)0x0) {
    pbVar7 = (byte *)0x0;
  }
  else {
    pbVar7 = (byte *)FUN_14001cfd0(lVar2,uVar9 + 1);
    if (pbVar7 == (byte *)0x0) {
      pbVar7 = (byte *)0x0;
    }
    else {
      FUN_1400d2d90((undefined8 *)pbVar7,puVar4,uVar9);
      pbVar7[uVar9] = 0;
      bVar11 = *pbVar7;
      if ((char)(&DAT_1400fd560)[bVar11] < '\0') {
        bVar8 = 0x5d;
        if (bVar11 != 0x5b) {
          bVar8 = bVar11;
        }
        iVar10 = 1;
        uVar9 = 0;
        do {
          bVar11 = pbVar7[iVar10];
          if (pbVar7[iVar10] == bVar8) {
            if (pbVar7[(longlong)iVar10 + 1] != bVar8) goto LAB_140061fac;
            iVar10 = iVar10 + 1;
            bVar11 = bVar8;
          }
          pbVar7[uVar9] = bVar11;
          uVar9 = uVar9 + 1;
          iVar10 = iVar10 + 1;
        } while( true );
      }
    }
  }
LAB_140061fb3:
  *(byte **)(piVar5 + (longlong)iVar1 * 0x1c + -0x14) = pbVar7;
code_r0x000140061e1d:
  *(undefined8 **)(piVar5 + (longlong)iVar1 * 0x1c + -0x10) = param_6;
  *(char **)(piVar5 + (longlong)iVar1 * 0x1c + -8) = param_7;
  *(ulonglong **)(piVar5 + (longlong)iVar1 * 0x1c + -6) = param_8;
  return piVar5;
LAB_140061fac:
  pbVar7[uVar9 & 0xffffffff] = 0;
  goto LAB_140061fb3;
}

