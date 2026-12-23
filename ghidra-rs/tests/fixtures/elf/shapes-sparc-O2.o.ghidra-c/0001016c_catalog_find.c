
/* WARNING: Removing unreachable block (ram,0x000101c0) */
/* WARNING: Removing unreachable block (ram,0x0001016c) */
/* WARNING: Removing unreachable block (ram,0x000101a8) */
/* WARNING: Removing unreachable block (ram,0x00010190) */

longlong catalog_find(undefined4 param_1)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  undefined4 uVar4;
  
  uVar1 = catalog_find;
  uVar2 = catalog_find;
  FUN_00010190(catalog_find,param_1);
  if (uVar2 == 0) {
    return (ulonglong)uVar1 << 0x20;
  }
  iVar3 = uVar1 + 0x18;
  FUN_000101a8(iVar3,param_1);
  if (iVar3 == 0) {
    return CONCAT44(uVar1,1);
  }
  iVar3 = uVar1 + 0x30;
  FUN_000101c0(iVar3,param_1);
  uVar4 = 0xffffffff;
  if (iVar3 == 0) {
    uVar4 = 2;
  }
  return CONCAT44(uVar1,uVar4);
}

