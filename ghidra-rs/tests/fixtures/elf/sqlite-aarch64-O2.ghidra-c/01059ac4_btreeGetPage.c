
void btreeGetPage(long *param_1,int param_2,long *param_3)

{
  int iVar1;
  long lVar2;
  undefined1 uVar3;
  undefined8 uVar4;
  long local_18;
  
  iVar1 = (**(code **)(*param_1 + 0x108))(*param_1,param_2,&local_18);
  if (iVar1 == 0) {
    lVar2 = *(long *)(local_18 + 0x10);
    if (param_2 != *(int *)(lVar2 + 4)) {
      uVar4 = *(undefined8 *)(local_18 + 8);
      *(long *)(lVar2 + 0x70) = local_18;
      *(int *)(lVar2 + 4) = param_2;
      uVar3 = 100;
      if (param_2 != 1) {
        uVar3 = 0;
      }
      *(long **)(lVar2 + 0x48) = param_1;
      *(undefined8 *)(lVar2 + 0x50) = uVar4;
      *(undefined1 *)(lVar2 + 9) = uVar3;
    }
    *param_3 = lVar2;
  }
  return;
}

