
void FUN_14000a390(longlong *param_1,uint param_2,longlong param_3)

{
  code *pcVar1;
  undefined4 uVar2;
  undefined8 *puVar3;
  
  *(uint *)(param_1 + 10) = param_2;
  if ((param_2 & 0xfb) == 10 && param_2 != 0xc0a) {
    pcVar1 = *(code **)(*param_1 + 0x80);
    if (pcVar1 == (code *)0x0) {
      uVar2 = 0;
    }
    else {
      uVar2 = (*pcVar1)(*param_1,0,0);
    }
    *(undefined4 *)(param_1 + 0xb) = uVar2;
  }
  if (param_3 == 0) {
    *(uint *)(param_1 + 10) = param_2;
    if ((param_2 != 0) || (param_1[0x32] != 0)) {
      FUN_140020a40(param_1,param_2);
      return;
    }
  }
  else {
    if (param_1[0x32] == 0) {
      puVar3 = FUN_14001cfd0((longlong)param_1,0x38);
      if (puVar3 == (undefined8 *)0x0) {
        param_1[0x32] = 0;
        return;
      }
      *puVar3 = 0;
      puVar3[1] = 0;
      puVar3[4] = 0;
      puVar3[5] = 0;
      puVar3[2] = 0;
      puVar3[3] = 0;
      puVar3[6] = 0;
      *(undefined2 *)(puVar3 + 1) = 1;
      puVar3[5] = param_1;
      param_1[0x32] = (longlong)puVar3;
    }
    puVar3 = (undefined8 *)FUN_140020970(param_1,param_3);
    if ((longlong *)param_1[0x32] != (longlong *)0x0) {
      FUN_14000d980((longlong *)param_1[0x32],puVar3,-1,'\x01',FUN_14000e210);
    }
  }
  return;
}

