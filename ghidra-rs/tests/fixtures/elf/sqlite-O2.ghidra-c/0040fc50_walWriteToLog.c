
void walWriteToLog(long param_1,long param_2,int param_3,long param_4)

{
  long lVar1;
  int iVar2;
  uint uVar3;
  int iVar4;
  bool bVar5;
  
  lVar1 = *(long *)(param_1 + 0x10);
  if ((lVar1 <= param_4) || (param_3 + param_4 < lVar1)) {
LAB_0040fd0f:
                    /* WARNING: Could not recover jumptable at 0x0040fd25. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (**(code **)(**(long **)(param_1 + 8) + 0x18))(*(long **)(param_1 + 8),param_2,param_3,param_4);
    return;
  }
  iVar4 = (int)lVar1 - (int)param_4;
  iVar2 = (**(code **)(**(long **)(param_1 + 8) + 0x18))(*(long **)(param_1 + 8),param_2,iVar4);
  if (iVar2 == 0) {
    bVar5 = false;
    param_3 = param_3 - iVar4;
    uVar3 = *(uint *)(param_1 + 0x18) & 3;
    if (uVar3 != 0) {
      iVar2 = (**(code **)(**(long **)(param_1 + 8) + 0x28))(*(long **)(param_1 + 8),uVar3);
      bVar5 = iVar2 != 0;
    }
    if ((param_3 != 0) && (!bVar5)) {
      param_4 = param_4 + iVar4;
      param_2 = param_2 + iVar4;
      goto LAB_0040fd0f;
    }
  }
  return;
}

