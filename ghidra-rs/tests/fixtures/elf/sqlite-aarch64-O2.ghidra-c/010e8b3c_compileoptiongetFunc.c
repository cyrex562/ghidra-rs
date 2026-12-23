
void compileoptiongetFunc(undefined8 param_1,undefined8 param_2,undefined8 *param_3)

{
  ushort uVar1;
  uint uVar2;
  undefined *puVar3;
  uint *puVar4;
  
  puVar4 = (uint *)*param_3;
  uVar1 = (ushort)puVar4[2];
  if ((uVar1 & 0x24) == 0) {
    if ((uVar1 >> 3 & 1) != 0) {
      uVar2 = doubleToInt64(*(undefined8 *)puVar4);
      goto joined_r0x010e8bac;
    }
    if (((uVar1 & 0x12) != 0) && (*(long *)(puVar4 + 4) != 0)) {
      uVar2 = memIntValue(puVar4);
      goto joined_r0x010e8bac;
    }
    uVar2 = 0;
  }
  else {
    uVar2 = *puVar4;
joined_r0x010e8bac:
    if (0x24 < uVar2) {
      puVar3 = (undefined *)0x0;
      goto LAB_010e8bc8;
    }
  }
  puVar3 = (&sqlite3azCompileOpt)[uVar2];
LAB_010e8bc8:
  setResultStrOrError(param_1,puVar3,0xffffffff,1,0);
  return;
}

