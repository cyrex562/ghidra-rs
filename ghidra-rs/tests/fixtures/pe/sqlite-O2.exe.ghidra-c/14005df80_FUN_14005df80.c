
void FUN_14005df80(longlong *param_1,char *param_2,longlong param_3,byte *param_4)

{
  byte *pbVar1;
  int *piVar2;
  int iVar3;
  longlong lVar4;
  longlong lVar5;
  int *piVar6;
  longlong lVar7;
  longlong local_38;
  int local_30;
  
  lVar4 = *param_1;
  lVar5 = param_1[0x27];
  if (((lVar5 == 0) || (*(char *)((longlong)param_1 + 0x10c) == '\x01')) ||
     ((*(byte *)(*(longlong *)
                  (*(longlong *)
                    (*(longlong *)(lVar4 + 0x20) + 8 + (ulonglong)*(byte *)(lVar4 + 0xc4) * 0x20) +
                  8) + 0x28) & 1) != 0)) {
    if (param_2 == (char *)0x0) {
      return;
    }
    FUN_14004fd70(lVar4,param_2);
    return;
  }
  piVar6 = *(int **)(lVar5 + 0x20);
  if (piVar6 == (int *)0x0) {
    piVar6 = (int *)FUN_1400b0080(lVar4,param_2);
  }
  else {
    iVar3 = *piVar6;
    lVar7 = (longlong)iVar3;
    if (iVar3 < piVar6[1]) {
      *piVar6 = iVar3 + 1;
      piVar2 = piVar6 + lVar7 * 8 + 4;
      piVar2[0] = 0;
      piVar2[1] = 0;
      piVar2[2] = 0;
      piVar2[3] = 0;
      (piVar6 + lVar7 * 8 + 8)[0] = 0;
      (piVar6 + lVar7 * 8 + 8)[1] = 0;
      *(char **)(piVar6 + lVar7 * 8 + 2) = param_2;
    }
    else {
      piVar6 = FUN_1400b0150(lVar4,piVar6,param_2);
    }
  }
  *(int **)(lVar5 + 0x20) = piVar6;
  if ((int)param_1[0xd] != 0) {
    FUN_140062220(param_1,piVar6,param_1 + 0xc,1);
    return;
  }
  local_30 = ((int)param_4 - (int)param_3) + 1;
  do {
    pbVar1 = (byte *)(param_3 + 1);
    param_3 = param_3 + 1;
    local_30 = local_30 + -1;
  } while (((&DAT_1400fd560)[*pbVar1] & 1) != 0);
  do {
    param_4 = param_4 + -1;
    local_30 = local_30 + -1;
  } while (((&DAT_1400fd560)[*param_4] & 1) != 0);
  local_38 = param_3;
  FUN_140062220(param_1,piVar6,&local_38,1);
  return;
}

