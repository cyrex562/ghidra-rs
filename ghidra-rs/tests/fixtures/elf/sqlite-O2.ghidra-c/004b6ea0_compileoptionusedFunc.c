
void compileoptionusedFunc(long *param_1,undefined8 param_2,long *param_3)

{
  int iVar1;
  long lVar2;
  
  lVar2 = *param_3;
  if (lVar2 != 0) {
    if (((~*(ushort *)(lVar2 + 8) & 0x202) == 0) && (*(char *)(lVar2 + 10) == '\x01')) {
      lVar2 = *(long *)(lVar2 + 0x10);
    }
    else {
      if ((*(ushort *)(lVar2 + 8) & 1) != 0) {
        return;
      }
      lVar2 = valueToText(lVar2,1);
    }
    if (lVar2 != 0) {
      iVar1 = sqlite3_compileoption_used();
      param_1 = (long *)*param_1;
      if ((*(byte *)((long)param_1 + 9) & 0x24) != 0) {
        vdbeReleaseAndSetInt64();
        return;
      }
      *param_1 = (long)iVar1;
      *(undefined2 *)(param_1 + 1) = 4;
    }
  }
  return;
}

