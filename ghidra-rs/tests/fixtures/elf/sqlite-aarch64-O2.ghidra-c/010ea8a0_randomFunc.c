
void randomFunc(undefined8 *param_1)

{
  ulong *puVar1;
  ulong local_8;
  
  sqlite3_randomness(8,&local_8);
  puVar1 = (ulong *)*param_1;
  if ((long)local_8 < 0) {
    local_8 = -(local_8 & 0x7fffffffffffffff);
  }
  if ((puVar1[1] & 0x2400) == 0) {
    *puVar1 = local_8;
    *(undefined2 *)(puVar1 + 1) = 4;
  }
  else {
    vdbeReleaseAndSetInt64();
  }
  return;
}

