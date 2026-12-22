
void returnSingleInt(long param_1,undefined8 param_2)

{
  int iVar1;
  long lVar2;
  long lVar3;
  undefined8 local_10;
  
  local_10 = param_2;
  sqlite3VdbeAddOp4Dup8_constprop_0_isra_0(param_1,0x47,1,&local_10,0xfffffff2);
  iVar1 = *(int *)(param_1 + 0x98);
  lVar3 = (long)iVar1;
  if (iVar1 < *(int *)(param_1 + 0x9c)) {
    *(int *)(param_1 + 0x98) = iVar1 + 1;
    lVar2 = *(long *)(param_1 + 0x90);
    *(undefined8 *)(lVar2 + lVar3 * 0x18) = 0x100000052;
    *(undefined8 *)(lVar2 + 8 + lVar3 * 0x18) = 1;
    *(undefined8 *)(lVar2 + 0x10 + lVar3 * 0x18) = 0;
    return;
  }
  growOp3(param_1,0x52,1,1,0);
  return;
}

