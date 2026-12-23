
void FUN_14002b630(longlong *param_1,undefined8 param_2,longlong *param_3)

{
  longlong lVar1;
  int iVar2;
  undefined1 uVar3;
  longlong local_28;
  
  iVar2 = (**(code **)(*param_1 + 0x108))(*param_1,param_2,&local_28);
  if (iVar2 == 0) {
    lVar1 = *(longlong *)(local_28 + 0x10);
    iVar2 = (int)param_2;
    if (iVar2 != *(int *)(lVar1 + 4)) {
      *(undefined8 *)(lVar1 + 0x50) = *(undefined8 *)(local_28 + 8);
      *(longlong *)(lVar1 + 0x70) = local_28;
      *(longlong **)(lVar1 + 0x48) = param_1;
      *(int *)(lVar1 + 4) = iVar2;
      uVar3 = 100;
      if (iVar2 != 1) {
        uVar3 = 0;
      }
      *(undefined1 *)(lVar1 + 9) = uVar3;
    }
    *param_3 = lVar1;
  }
  return;
}

