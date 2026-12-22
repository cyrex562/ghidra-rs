
void sqlite3SystemError(long *param_1,uint param_2)

{
  code *pcVar1;
  undefined4 uVar2;
  
  if ((param_2 == 0xc0a) || ((param_2 & 0xfb) != 10)) {
    return;
  }
  pcVar1 = *(code **)(*param_1 + 0x80);
  if (pcVar1 == (code *)0x0) {
    *(undefined4 *)(param_1 + 0xb) = 0;
    return;
  }
  uVar2 = (*pcVar1)(*param_1,0,0);
  *(undefined4 *)(param_1 + 0xb) = uVar2;
  return;
}

