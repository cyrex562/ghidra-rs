
undefined8 blobReadWrite(int *param_1,undefined8 param_2,ulong param_3,uint param_4,code *param_5)

{
  int iVar1;
  undefined8 uVar2;
  long lVar3;
  undefined8 *puVar4;
  long lVar5;
  long lVar6;
  
  if (param_1 == (int *)0x0) {
    sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x17542,&DAT_01004379);
    return 0x15;
  }
  lVar5 = *(long *)(param_1 + 8);
  if (((int)(param_4 | (uint)param_3) < 0) ||
     ((long)*param_1 < (long)((ulong)param_4 + (param_3 & 0xffffffff)))) {
    iVar1 = 1;
    *(undefined4 *)(lVar5 + 0x50) = 1;
  }
  else {
    lVar6 = *(long *)(param_1 + 6);
    if (lVar6 != 0) {
      lVar3 = *(long *)(param_1 + 4);
      iVar1 = param_1[1];
      puVar4 = *(undefined8 **)(lVar3 + 8);
      *(undefined8 *)(puVar4[1] + 8) = *puVar4;
      iVar1 = (*param_5)(lVar3,iVar1 + param_4,param_3,param_2);
      if (iVar1 != 4) {
        *(int *)(lVar6 + 0x38) = iVar1;
        *(int *)(lVar5 + 0x50) = iVar1;
        if ((iVar1 == 0) && (*(long *)(lVar5 + 0x188) == 0)) goto LAB_01040c34;
        goto LAB_01040c28;
      }
      if ((*(int *)(lVar6 + 0x24) == 0x319c2973) || (*(int *)(lVar6 + 0x24) == 0x2df20da3)) {
        sqlite3VdbeReset(lVar6);
      }
      sqlite3VdbeDelete(lVar6);
      param_1[6] = 0;
      param_1[7] = 0;
    }
    iVar1 = 4;
    *(undefined4 *)(lVar5 + 0x50) = 4;
  }
LAB_01040c28:
  sqlite3ErrorFinish(lVar5,iVar1);
LAB_01040c34:
  if ((iVar1 == 0) && (*(char *)(lVar5 + 99) == '\0')) {
    return 0;
  }
  uVar2 = apiHandleError(lVar5,iVar1);
  return uVar2;
}

