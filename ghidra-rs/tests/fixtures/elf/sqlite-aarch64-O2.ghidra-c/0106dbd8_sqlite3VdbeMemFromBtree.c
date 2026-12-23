
int sqlite3VdbeMemFromBtree(long param_1,ulong param_2,uint param_3,long param_4)

{
  int iVar1;
  undefined8 uVar2;
  long lVar3;
  
  lVar3 = *(long *)(param_1 + 0x20);
  *(undefined2 *)(param_4 + 8) = 1;
  if ((ulong)*(uint *)(lVar3 + 0x40) * (ulong)*(uint *)(lVar3 + 0x34) <
      (ulong)(param_3 + (int)param_2)) {
    iVar1 = 0xb;
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x13266,&DAT_01004379);
  }
  else {
    if (*(int *)(param_4 + 0x20) < (int)(param_3 + 1)) {
      param_2 = param_2 & 0xffffffff;
      iVar1 = sqlite3VdbeMemGrow(param_4,param_3 + 1,0);
      if (iVar1 != 0) {
        return iVar1;
      }
      uVar2 = *(undefined8 *)(param_4 + 0x10);
    }
    else {
      uVar2 = *(undefined8 *)(param_4 + 0x18);
      *(undefined2 *)(param_4 + 8) = 1;
      *(undefined8 *)(param_4 + 0x10) = uVar2;
    }
    iVar1 = accessPayload(param_1,param_2,param_3,uVar2,0);
    if (iVar1 == 0) {
      *(undefined1 *)(*(long *)(param_4 + 0x10) + (ulong)param_3) = 0;
      *(undefined2 *)(param_4 + 8) = 0x10;
      *(uint *)(param_4 + 0xc) = param_3;
    }
    else if (((*(ushort *)(param_4 + 8) & 0x2400) != 0) || (*(int *)(param_4 + 0x20) != 0)) {
      vdbeMemClear(param_4);
    }
  }
  return iVar1;
}

