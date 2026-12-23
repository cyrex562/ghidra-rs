
void compileoptionusedFunc(long *param_1,undefined8 param_2,long *param_3)

{
  ulong uVar1;
  ulong *puVar2;
  long lVar3;
  
  lVar3 = *param_3;
  if (lVar3 != 0) {
    if ((((*(ushort *)(lVar3 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(lVar3 + 10) == '\x01')) {
      lVar3 = *(long *)(lVar3 + 0x10);
    }
    else {
      if ((*(ushort *)(lVar3 + 8) & 1) != 0) {
        return;
      }
      lVar3 = valueToText(lVar3,1);
    }
    if (lVar3 != 0) {
      uVar1 = sqlite3_compileoption_used();
      puVar2 = (ulong *)*param_1;
      if ((puVar2[1] & 0x2400) != 0) {
        vdbeReleaseAndSetInt64();
        return;
      }
      *puVar2 = uVar1 & 0xffffffff;
      *(undefined2 *)(puVar2 + 1) = 4;
    }
  }
  return;
}

