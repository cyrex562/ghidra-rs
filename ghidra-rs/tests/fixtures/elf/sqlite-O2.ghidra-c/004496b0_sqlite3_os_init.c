
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 sqlite3_os_init(void)

{
  int iVar1;
  int iVar2;
  undefined1 *puVar3;
  undefined1 *puVar4;
  
  iVar1 = sqlite3_initialize();
  puVar3 = aVfs_75;
  puVar4 = aVfs_75;
  if (iVar1 == 0) {
    vfsUnlink(aVfs_75);
    aVfs_75._16_8_ = vfsList;
    vfsList = puVar3;
  }
  iVar1 = 1;
  do {
    puVar4 = puVar4 + 0xa8;
    iVar2 = sqlite3_initialize();
    if (iVar2 == 0) {
      vfsUnlink(puVar4);
      puVar3 = vfsList;
      if (vfsList == (undefined1 *)0x0) {
        *(undefined8 *)(puVar4 + 0x10) = 0;
        vfsList = puVar4;
      }
      else {
        *(undefined8 *)(puVar4 + 0x10) = *(undefined8 *)(vfsList + 0x10);
        *(undefined1 **)(puVar3 + 0x10) = puVar4;
      }
    }
    iVar1 = iVar1 + 1;
  } while (iVar1 != 4);
  azTempDirs = getenv("SQLITE_TMPDIR");
  _DAT_004db188 = getenv("TMPDIR");
  return 0;
}

