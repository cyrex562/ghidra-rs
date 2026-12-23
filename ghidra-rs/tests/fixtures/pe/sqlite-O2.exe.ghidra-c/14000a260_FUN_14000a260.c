
undefined8 * FUN_14000a260(longlong *param_1,longlong param_2,longlong *param_3,longlong param_4)

{
  int *piVar1;
  int iVar2;
  undefined8 *puVar3;
  undefined8 uVar4;
  longlong lVar5;
  
  if (param_3 == param_1) {
    FUN_14000a390(param_1,1,0x1400fd41f);
  }
  else {
    puVar3 = (undefined8 *)FUN_140002c10(0x48);
    if (puVar3 == (undefined8 *)0x0) {
      *(undefined4 *)(param_1 + 10) = 7;
      FUN_140020a40(param_1,7);
    }
    else {
      puVar3[6] = 0;
      puVar3[7] = 0;
      puVar3[4] = 0;
      puVar3[5] = 0;
      puVar3[2] = 0;
      puVar3[3] = 0;
      *puVar3 = 0;
      puVar3[1] = 0;
      puVar3[8] = 0;
      uVar4 = FUN_14000a4b0(param_1,(longlong)param_3,param_4);
      puVar3[5] = uVar4;
      lVar5 = FUN_14000a4b0(param_1,(longlong)param_1,param_2);
      puVar3[1] = lVar5;
      *puVar3 = param_1;
      puVar3[4] = param_3;
      *(undefined4 *)(puVar3 + 3) = 1;
      *(undefined4 *)((longlong)puVar3 + 0x3c) = 0;
      if ((puVar3[5] != 0) && (lVar5 != 0)) {
        if (*(char *)(lVar5 + 0x10) == '\0') {
          piVar1 = (int *)(puVar3[5] + 0x18);
          *piVar1 = *piVar1 + 1;
          return puVar3;
        }
        FUN_14000a390(param_1,1,0x1400fe7fc);
      }
      if (DAT_14011ca28 != 0) {
        iVar2 = (*DAT_14011ca60)(puVar3);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar3);
    }
  }
  return (undefined8 *)0x0;
}

