
undefined8 _main(undefined8 param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  
                    /* local function entry for global function main at {@address 010118c0} */
  iVar1 = leaf_add(param_1,2);
  iVar2 = _fact((long)((int)param_1 + 4));
  iVar3 = _apply(0x1009988,param_1);
  iVar4 = classify(param_1);
  uVar5 = iVar2 + iVar1 + iVar3 + iVar4;
  _printf((char *)0xff8238,(long)(int)uVar5);
  if (100000 < (int)uVar5) {
                    /* WARNING: Subroutine does not return */
    _die(uVar5 & 0xff);
  }
  return 0;
}

