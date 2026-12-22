
void sumFinalize(undefined8 *param_1)

{
  ulong uVar1;
  ulong *puVar2;
  ulong *puVar3;
  
  if ((*(byte *)(param_1[2] + 9) & 0x20) == 0) {
    puVar3 = (ulong *)createAggContext(param_1,0);
  }
  else {
    puVar3 = *(ulong **)(param_1[2] + 0x10);
  }
  if ((puVar3 != (ulong *)0x0) && (0 < (long)puVar3[2])) {
    puVar2 = (ulong *)*param_1;
    if ((char)puVar3[3] != '\0') {
      *(undefined4 *)((long)param_1 + 0x24) = 1;
      sqlite3VdbeMemSetStr(puVar2,"integer overflow",0xffffffffffffffff,1,0xffffffffffffffff);
      return;
    }
    if (*(char *)((long)puVar3 + 0x19) == '\0') {
      if ((puVar2[1] & 0x2400) != 0) {
        vdbeReleaseAndSetInt64(puVar2);
        return;
      }
      *puVar2 = puVar3[1];
      *(undefined2 *)(puVar2 + 1) = 4;
    }
    else {
      uVar1 = *puVar3;
      if ((puVar2[1] & 0x2400) == 0) {
        *(undefined2 *)(puVar2 + 1) = 1;
      }
      else {
        vdbeMemClearExternAndSetNull(puVar2);
      }
      if (((~uVar1 & 0x7ff0000000000000) != 0) || ((uVar1 & 0xfffffffffffff) == 0)) {
        *puVar2 = uVar1;
        *(undefined2 *)(puVar2 + 1) = 8;
      }
    }
  }
  return;
}

