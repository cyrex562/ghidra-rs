
void compileoptiongetFunc(undefined8 param_1,undefined8 param_2,undefined8 *param_3)

{
  uint uVar1;
  undefined *puVar2;
  
  uVar1 = sqlite3VdbeIntValue(*param_3);
  puVar2 = (undefined *)0x0;
  if (uVar1 < 0x25) {
    puVar2 = (&sqlite3azCompileOpt)[(int)uVar1];
  }
  setResultStrOrError(param_1,puVar2,0xffffffff,1,0);
  return;
}

