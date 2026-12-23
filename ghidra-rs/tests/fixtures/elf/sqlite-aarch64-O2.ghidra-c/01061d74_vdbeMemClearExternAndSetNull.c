
void vdbeMemClearExternAndSetNull(undefined8 *param_1)

{
  ushort uVar1;
  
  uVar1 = *(ushort *)(param_1 + 1);
  if ((uVar1 >> 0xd & 1) != 0) {
    sqlite3VdbeMemFinalize(param_1,*param_1);
    uVar1 = *(ushort *)(param_1 + 1);
  }
  if ((uVar1 >> 10 & 1) != 0) {
    (*(code *)param_1[6])(param_1[2]);
  }
  *(undefined2 *)(param_1 + 1) = 1;
  return;
}

