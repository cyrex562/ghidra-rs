
undefined8 growVTrans(long param_1)

{
  long lVar1;
  undefined8 uVar2;
  long lVar3;
  
  if (0x33333332 < *(int *)(param_1 + 0x214) * -0x33333333 + 0x19999999U) {
    return 0;
  }
  lVar1 = sqlite3DbRealloc(param_1,*(undefined8 *)(param_1 + 0x238),
                           (long)*(int *)(param_1 + 0x214) * 8 + 0x28);
  if (lVar1 == 0) {
    uVar2 = 7;
  }
  else {
    lVar3 = (long)*(int *)(param_1 + 0x214);
    *(undefined8 *)(lVar1 + 0x20 + lVar3 * 8) = 0;
    *(undefined1 (*) [16])(lVar1 + lVar3 * 8) = (undefined1  [16])0x0;
    *(undefined1 (*) [16])(lVar1 + 0x10 + lVar3 * 8) = (undefined1  [16])0x0;
    *(long *)(param_1 + 0x238) = lVar1;
    uVar2 = 0;
  }
  return uVar2;
}

