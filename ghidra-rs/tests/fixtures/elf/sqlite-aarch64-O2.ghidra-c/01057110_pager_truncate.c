
undefined8 pager_truncate(long param_1,uint param_2)

{
  int iVar1;
  undefined8 uVar2;
  long lVar3;
  ulong uVar4;
  usize len;
  ____u8 dest;
  long local_28;
  
  lVar3 = **(long **)(param_1 + 0x48);
  if ((lVar3 == 0) || (0xfffffffc < *(byte *)(param_1 + 0x15) - 4)) {
    return 0;
  }
  uVar4 = *(ulong *)(param_1 + 0xc0);
  uVar2 = (**(code **)(lVar3 + 0x30))(*(long **)(param_1 + 0x48),&local_28);
  if ((int)uVar2 != 0) {
    return uVar2;
  }
  len = (usize)(int)uVar4;
  lVar3 = len * param_2;
  if (local_28 == lVar3) {
    return 0;
  }
  if (lVar3 < local_28) {
    uVar2 = (**(code **)(**(long **)(param_1 + 0x48) + 0x20))(*(long **)(param_1 + 0x48),lVar3);
    iVar1 = (int)uVar2;
  }
  else {
    if (lVar3 < (long)(local_28 + len)) goto LAB_010571e8;
    dest = *(____u8 *)(param_1 + 0x110);
    fastMemset(dest,0,len);
    uVar2 = (**(code **)(**(long **)(param_1 + 0x48) + 0x18))
                      (*(long **)(param_1 + 0x48),dest,uVar4 & 0xffffffff,lVar3 - len);
    iVar1 = (int)uVar2;
  }
  if (iVar1 != 0) {
    return uVar2;
  }
LAB_010571e8:
  *(uint *)(param_1 + 0x28) = param_2;
  return 0;
}

