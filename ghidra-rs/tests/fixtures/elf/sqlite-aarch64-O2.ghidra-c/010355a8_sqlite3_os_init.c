
undefined8 sqlite3_os_init(void)

{
  int iVar1;
  undefined1 *puVar2;
  undefined1 *puVar3;
  undefined1 *puVar4;
  
  iVar1 = sqlite3_initialize();
  if (iVar1 == 0) {
    if (vfsList == &sqlite3_os_init_aVfs) {
      puVar2 = DAT_011182b0;
    }
    else {
      puVar2 = vfsList;
      if (vfsList != (undefined1 *)0x0) {
        puVar3 = vfsList;
        do {
          puVar4 = puVar3;
          puVar3 = *(undefined1 **)(puVar4 + 0x10);
          if (puVar3 == (undefined1 *)0x0) break;
        } while (puVar3 != &sqlite3_os_init_aVfs);
        if (puVar3 == &sqlite3_os_init_aVfs) {
          *(undefined1 **)(puVar4 + 0x10) = DAT_011182b0;
        }
      }
    }
    vfsList = &sqlite3_os_init_aVfs;
    DAT_011182b0 = puVar2;
    iVar1 = sqlite3_initialize();
    if (iVar1 != 0) goto LAB_010355c4;
LAB_010356a4:
    puVar2 = vfsList;
    if (vfsList == &DAT_01118348) {
      vfsList = DAT_01118358;
      puVar2 = DAT_01118358;
      if (DAT_01118358 != (undefined1 *)0x0) goto LAB_0103570c;
LAB_01035724:
      DAT_01118358 = (undefined1 *)0x0;
      vfsList = &DAT_01118348;
      iVar1 = sqlite3_initialize();
    }
    else {
      if (vfsList == (undefined1 *)0x0) goto LAB_01035724;
      puVar3 = vfsList;
      do {
        puVar4 = puVar3;
        puVar3 = *(undefined1 **)(puVar4 + 0x10);
        if (puVar3 == (undefined1 *)0x0) break;
      } while (puVar3 != &DAT_01118348);
      if (puVar3 == &DAT_01118348) {
        *(undefined1 **)(puVar4 + 0x10) = DAT_01118358;
      }
LAB_0103570c:
      DAT_01118358 = *(undefined1 **)(puVar2 + 0x10);
      *(undefined **)(puVar2 + 0x10) = &DAT_01118348;
      iVar1 = sqlite3_initialize();
    }
    if (iVar1 != 0) goto LAB_010355cc;
LAB_01035734:
    puVar2 = vfsList;
    if (vfsList == &DAT_011183f0) {
      vfsList = DAT_01118400;
      puVar2 = DAT_01118400;
      if (DAT_01118400 != (undefined1 *)0x0) goto LAB_01035790;
LAB_010357a8:
      DAT_01118400 = (undefined1 *)0x0;
      vfsList = &DAT_011183f0;
      iVar1 = sqlite3_initialize();
      puVar2 = vfsList;
    }
    else {
      if (vfsList == (undefined1 *)0x0) goto LAB_010357a8;
      puVar3 = vfsList;
      do {
        puVar4 = puVar3;
        puVar3 = *(undefined1 **)(puVar4 + 0x10);
        if (puVar3 == (undefined1 *)0x0) break;
      } while (puVar3 != &DAT_011183f0);
      if (puVar3 == &DAT_011183f0) {
        *(undefined1 **)(puVar4 + 0x10) = DAT_01118400;
      }
LAB_01035790:
      DAT_01118400 = *(undefined1 **)(puVar2 + 0x10);
      *(undefined **)(puVar2 + 0x10) = &DAT_011183f0;
      iVar1 = sqlite3_initialize();
      puVar2 = vfsList;
    }
  }
  else {
    iVar1 = sqlite3_initialize();
    if (iVar1 == 0) goto LAB_010356a4;
LAB_010355c4:
    iVar1 = sqlite3_initialize();
    if (iVar1 == 0) goto LAB_01035734;
LAB_010355cc:
    iVar1 = sqlite3_initialize();
    puVar2 = vfsList;
  }
  vfsList = puVar2;
  if (iVar1 != 0) goto LAB_010357b8;
  if (puVar2 == &DAT_01118498) {
    puVar2 = DAT_011184a8;
    vfsList = DAT_011184a8;
    if (DAT_011184a8 == (undefined1 *)0x0) goto LAB_010356f0;
  }
  else {
    if (puVar2 == (undefined1 *)0x0) {
LAB_010356f0:
      DAT_011184a8 = (undefined1 *)0x0;
      vfsList = &DAT_01118498;
      goto LAB_010357b8;
    }
    puVar3 = puVar2;
    do {
      puVar4 = puVar3;
      puVar3 = *(undefined1 **)(puVar4 + 0x10);
      if (puVar3 == (undefined1 *)0x0) break;
    } while (puVar3 != &DAT_01118498);
    if (puVar3 == &DAT_01118498) {
      *(undefined1 **)(puVar4 + 0x10) = DAT_011184a8;
    }
  }
  DAT_011184a8 = *(undefined1 **)(puVar2 + 0x10);
  *(undefined **)(puVar2 + 0x10) = &DAT_01118498;
LAB_010357b8:
  azTempDirs = getenv("SQLITE_TMPDIR");
  DAT_011189d0 = getenv("TMPDIR");
  return 0;
}

