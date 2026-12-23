
void FUN_1400bfd10(longlong *param_1,longlong param_2)

{
  longlong *plVar1;
  longlong lVar2;
  int *piVar3;
  code *pcVar4;
  code *pcVar5;
  longlong local_10;
  
  plVar1 = (longlong *)param_1[1];
  plVar1[1] = *param_1;
  lVar2 = *plVar1;
  *(longlong *)(lVar2 + 0xa0) = param_2;
  piVar3 = (int *)**(undefined8 **)(lVar2 + 0x48);
  if ((piVar3 != (int *)0x0) && (2 < *piVar3)) {
    *(bool *)(lVar2 + 0x1b) = 0 < param_2;
    pcVar5 = FUN_140026150;
    if (0 < param_2) {
      pcVar5 = FUN_140025ef0;
    }
    pcVar4 = FUN_140025ee0;
    if (*(int *)(lVar2 + 0x30) == 0) {
      pcVar4 = pcVar5;
    }
    *(code **)(lVar2 + 0x108) = pcVar4;
    local_10 = param_2;
    (**(code **)(piVar3 + 0x14))(*(undefined8 **)(lVar2 + 0x48),0x12,&local_10);
  }
  return;
}

