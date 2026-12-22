
void closeUnixFile_isra_0(undefined8 *param_1)

{
  int iVar1;
  int *piVar2;
  char *pcVar3;
  ulong uVar4;
  undefined8 *puVar5;
  char *pcVar6;
  byte bVar7;
  
  bVar7 = 0;
  if (param_1[0xd] != 0) {
    (*(code *)PTR_munmap_004db430)(param_1[0xd],param_1[0xb]);
    param_1[0xd] = 0;
    *(undefined1 (*) [16])(param_1 + 10) = (undefined1  [16])0x0;
  }
  if (-1 < *(int *)(param_1 + 3)) {
    iVar1 = (*(code *)PTR_close_004db220)();
    if (iVar1 != 0) {
      pcVar6 = (char *)param_1[7];
      piVar2 = __errno_location();
      iVar1 = *piVar2;
      pcVar3 = strerror(iVar1);
      if (pcVar6 == (char *)0x0) {
        pcVar6 = "";
      }
      sqlite3_log(0x100a,"os_unix.c:%d: (%d) %s(%s) - %s",0x8dea,iVar1,"close",pcVar6,pcVar3);
    }
    *(undefined4 *)(param_1 + 3) = 0xffffffff;
  }
  sqlite3_free(param_1[6]);
  *param_1 = 0;
  param_1[0xe] = 0;
  puVar5 = (undefined8 *)((ulong)(param_1 + 1) & 0xfffffffffffffff8);
  for (uVar4 = (ulong)(((int)param_1 -
                       (int)(undefined8 *)((ulong)(param_1 + 1) & 0xfffffffffffffff8)) + 0x78U >> 3)
      ; uVar4 != 0; uVar4 = uVar4 - 1) {
    *puVar5 = 0;
    puVar5 = puVar5 + (ulong)bVar7 * -2 + 1;
  }
  return;
}

