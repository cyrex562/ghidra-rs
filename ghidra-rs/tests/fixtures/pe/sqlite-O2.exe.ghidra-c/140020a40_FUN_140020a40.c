
void FUN_140020a40(longlong *param_1,uint param_2)

{
  longlong *plVar1;
  code *pcVar2;
  undefined4 uVar3;
  
  plVar1 = (longlong *)param_1[0x32];
  if (plVar1 != (longlong *)0x0) {
    if ((*(byte *)((longlong)plVar1 + 9) & 0x24) == 0) {
      *(undefined2 *)(plVar1 + 1) = 1;
    }
    else {
      FUN_140032c20(plVar1);
    }
  }
  if ((param_2 & 0xfb) == 10 && param_2 != 0xc0a) {
    pcVar2 = *(code **)(*param_1 + 0x80);
    if (pcVar2 == (code *)0x0) {
      uVar3 = 0;
    }
    else {
      uVar3 = (*pcVar2)(*param_1,0,0);
    }
    *(undefined4 *)(param_1 + 0xb) = uVar3;
  }
  return;
}

