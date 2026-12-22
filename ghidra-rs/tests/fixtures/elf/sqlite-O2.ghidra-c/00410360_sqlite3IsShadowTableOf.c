
undefined8 sqlite3IsShadowTableOf(long param_1,undefined8 *param_2,long param_3)

{
  int *piVar1;
  code *UNRECOVERED_JUMPTABLE;
  int iVar2;
  size_t sVar3;
  char *pcVar4;
  long lVar5;
  undefined8 uVar6;
  uint uVar7;
  uint uVar8;
  
  if (*(char *)((long)param_2 + 0x3f) != '\x01') {
    return 0;
  }
  pcVar4 = (char *)*param_2;
  if (pcVar4 == (char *)0x0) {
    if (param_3 != 0) {
      return 0;
    }
    pcVar4 = (char *)0x0;
    uVar7 = 0;
  }
  else {
    if (param_3 == 0) {
      return 0;
    }
    sVar3 = strlen(pcVar4);
    uVar7 = (uint)sVar3 & 0x3fffffff;
    uVar8 = uVar7;
    iVar2 = sqlite3_strnicmp_part_0(param_3,pcVar4,uVar7);
    if (iVar2 != 0) {
      return 0;
    }
    pcVar4 = (char *)((int)uVar8 + param_3);
  }
  if (*pcVar4 == '_') {
    lVar5 = findElementWithHash(param_1 + 0x218,*(undefined8 *)param_2[9],0);
    if (((*(undefined8 **)(lVar5 + 0x10) != (undefined8 *)0x0) &&
        (piVar1 = (int *)**(undefined8 **)(lVar5 + 0x10), 2 < *piVar1)) &&
       (UNRECOVERED_JUMPTABLE = *(code **)(piVar1 + 0x2e), UNRECOVERED_JUMPTABLE != (code *)0x0)) {
                    /* WARNING: Could not recover jumptable at 0x00410435. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      uVar6 = (*UNRECOVERED_JUMPTABLE)(param_3 + (int)(uVar7 + 1));
      return uVar6;
    }
  }
  return 0;
}

