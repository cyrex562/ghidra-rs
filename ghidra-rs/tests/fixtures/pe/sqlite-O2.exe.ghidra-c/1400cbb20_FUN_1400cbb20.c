
void FUN_1400cbb20(undefined8 *param_1,char *param_2,ulonglong *param_3,ulonglong *param_4)

{
  int iVar1;
  double dVar2;
  longlong *plVar3;
  undefined8 *puVar4;
  undefined1 *puVar5;
  
  if (param_3 == (ulonglong *)0x0) {
LAB_1400cbb7e:
    dVar2 = 0.0;
  }
  else if (((~(uint)param_3[1] & 0x202) == 0) && (*(char *)((longlong)param_3 + 10) == '\x01')) {
    dVar2 = (double)param_3[2];
  }
  else {
    if (((uint)param_3[1] & 1) != 0) goto LAB_1400cbb7e;
    dVar2 = (double)FUN_140033110(param_3,1);
  }
  if (param_4 != (ulonglong *)0x0) {
    if (((~(uint)param_4[1] & 0x202) == 0) && (*(char *)((longlong)param_4 + 10) == '\x01')) {
      plVar3 = (longlong *)param_4[2];
      goto LAB_1400cbbbe;
    }
    if (((uint)param_4[1] & 1) == 0) {
      plVar3 = (longlong *)FUN_140033110(param_4,1);
      goto LAB_1400cbbbe;
    }
  }
  plVar3 = (longlong *)0x0;
LAB_1400cbbbe:
  puVar5 = &DAT_140105fe5;
  if (*param_2 == '\0') {
    puVar5 = &DAT_1400fd294;
  }
  puVar4 = FUN_140005e30((undefined1 (*) [16])"error in %s %s%s%s: %s",dVar2,plVar3,(longlong)puVar5
                        );
  *(undefined4 *)((longlong)param_1 + 0x24) = 1;
  FUN_14000d980((longlong *)*param_1,puVar4,-1,'\x01',(undefined *)0xffffffffffffffff);
  if (puVar4 == (undefined8 *)0x0) {
    return;
  }
  if (DAT_14011ca28 != 0) {
    iVar1 = (*DAT_14011ca60)(puVar4);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar1;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x0001400cbc4a. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_14011ca50)(puVar4);
  return;
}

