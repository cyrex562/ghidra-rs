
ulong sqlite3VdbeMemFromBtree(long param_1,int param_2,uint param_3,long param_4)

{
  long lVar1;
  int iVar2;
  ulong uVar3;
  undefined8 uVar4;
  
  lVar1 = *(long *)(param_1 + 0x20);
  *(undefined2 *)(param_4 + 8) = 1;
  if ((long)((ulong)*(uint *)(lVar1 + 0x34) * (ulong)*(uint *)(lVar1 + 0x40)) <
      (long)(ulong)(param_2 + param_3)) {
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x13266,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    return 0xb;
  }
  if (*(int *)(param_4 + 0x20) < (int)(param_3 + 1)) {
    iVar2 = sqlite3VdbeMemGrow(param_4,param_3 + 1,0);
    if (iVar2 != 0) {
      return 7;
    }
    uVar4 = *(undefined8 *)(param_4 + 0x10);
  }
  else {
    uVar4 = *(undefined8 *)(param_4 + 0x18);
    *(undefined8 *)(param_4 + 0x10) = uVar4;
  }
  uVar3 = accessPayload(param_1,param_2,param_3,uVar4,0);
  if ((int)uVar3 == 0) {
    *(undefined1 *)(*(long *)(param_4 + 0x10) + (ulong)param_3) = 0;
    *(undefined2 *)(param_4 + 8) = 0x10;
    *(uint *)(param_4 + 0xc) = param_3;
  }
  else if (((*(byte *)(param_4 + 9) & 0x24) != 0) || (*(int *)(param_4 + 0x20) != 0)) {
    vdbeMemClear(param_4);
    uVar3 = uVar3 & 0xffffffff;
  }
  return uVar3;
}

