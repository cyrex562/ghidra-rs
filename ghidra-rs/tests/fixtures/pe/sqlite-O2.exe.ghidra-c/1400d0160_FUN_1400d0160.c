
void FUN_1400d0160(longlong *param_1,undefined8 *param_2,int param_3)

{
  longlong lVar1;
  undefined8 *puVar2;
  longlong lVar3;
  longlong *plVar4;
  longlong *plVar5;
  
  if ((param_3 == 0) && (lVar1 = *param_1, *(uint *)(lVar1 + 0x14) <= *(uint *)(lVar1 + 8))) {
    param_2[6] = lVar1 + 0x18;
    lVar3 = *(longlong *)(lVar1 + 0x40);
    param_2[5] = lVar3;
    *(undefined8 **)(lVar3 + 0x30) = param_2;
    *(undefined8 **)(lVar1 + 0x40) = param_2;
    *(int *)((longlong)param_1 + 0x34) = *(int *)((longlong)param_1 + 0x34) + 1;
    return;
  }
  lVar1 = param_2[4];
  plVar4 = (longlong *)
           (((ulonglong)*(uint *)(param_2 + 2) % (ulonglong)*(uint *)(lVar1 + 0x3c)) * 8 +
           *(longlong *)(lVar1 + 0x40));
  do {
    plVar5 = plVar4;
    puVar2 = (undefined8 *)*plVar5;
    plVar4 = puVar2 + 3;
  } while (puVar2 != param_2);
  *plVar5 = *plVar4;
  *(int *)(lVar1 + 0x38) = *(int *)(lVar1 + 0x38) + -1;
  FUN_1400d06d0(param_2);
  return;
}

