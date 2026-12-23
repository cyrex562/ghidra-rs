
undefined8 FUN_140017e40(longlong param_1,int param_2)

{
  int iVar1;
  code *pcVar2;
  longlong lVar3;
  
  pcVar2 = FUN_140017e90;
  if (param_2 < 1) {
    pcVar2 = (code *)0x0;
  }
  lVar3 = 0;
  if (0 < param_2) {
    lVar3 = param_1;
  }
  iVar1 = 0;
  if (0 < param_2) {
    iVar1 = param_2;
  }
  *(code **)(param_1 + 0x280) = pcVar2;
  *(longlong *)(param_1 + 0x288) = lVar3;
  *(undefined4 *)(param_1 + 0x290) = 0;
  *(int *)(param_1 + 0x2e4) = iVar1;
  return 0;
}

