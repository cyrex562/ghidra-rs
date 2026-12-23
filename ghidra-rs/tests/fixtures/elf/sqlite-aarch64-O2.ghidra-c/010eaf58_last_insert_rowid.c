
void last_insert_rowid(long *param_1)

{
  undefined8 *puVar1;
  
  puVar1 = (undefined8 *)*param_1;
  if ((*(ushort *)(puVar1 + 1) & 0x2400) == 0) {
    *puVar1 = *(undefined8 *)(puVar1[5] + 0x38);
    *(undefined2 *)(puVar1 + 1) = 4;
    return;
  }
  vdbeReleaseAndSetInt64();
  return;
}

