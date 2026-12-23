
void sqlite3ErrorFinish(long *param_1,uint param_2)

{
  undefined4 uVar1;
  long lVar2;
  code *pcVar3;
  
  lVar2 = param_1[0x31];
  if (lVar2 != 0) {
    if ((*(ushort *)(lVar2 + 8) & 0x2400) == 0) {
      *(undefined2 *)(lVar2 + 8) = 1;
    }
    else {
      vdbeMemClearExternAndSetNull();
    }
  }
  if ((param_2 != 0xc0a) && ((param_2 & 0xfb) == 10)) {
    pcVar3 = *(code **)(*param_1 + 0x80);
    if (pcVar3 == (code *)0x0) {
      uVar1 = 0;
    }
    else {
      uVar1 = (*pcVar3)(*param_1,0,0);
    }
    *(undefined4 *)(param_1 + 0xb) = uVar1;
  }
  return;
}

