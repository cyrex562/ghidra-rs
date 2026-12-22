
void sqlite3ErrorFinish(long *param_1,uint param_2)

{
  long lVar1;
  code *pcVar2;
  undefined4 uVar3;
  
  lVar1 = param_1[0x31];
  if (lVar1 != 0) {
    if ((*(byte *)(lVar1 + 9) & 0x24) == 0) {
      *(undefined2 *)(lVar1 + 8) = 1;
    }
    else {
      vdbeMemClearExternAndSetNull();
    }
  }
  if ((param_2 == 0xc0a) || ((param_2 & 0xfb) != 10)) {
    return;
  }
  uVar3 = 0;
  pcVar2 = *(code **)(*param_1 + 0x80);
  if (pcVar2 != (code *)0x0) {
    uVar3 = (*pcVar2)(*param_1,0,0);
  }
  *(undefined4 *)(param_1 + 0xb) = uVar3;
  return;
}

