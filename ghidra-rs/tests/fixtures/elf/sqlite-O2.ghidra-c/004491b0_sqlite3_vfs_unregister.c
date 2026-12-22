
ulong sqlite3_vfs_unregister(undefined8 param_1)

{
  ulong uVar1;
  
  uVar1 = sqlite3_initialize();
  if ((int)uVar1 == 0) {
    vfsUnlink(param_1);
    uVar1 = uVar1 & 0xffffffff;
  }
  return uVar1;
}

