
void sqlite3AutoLoadExtensions(undefined8 param_1)

{
  bool bVar1;
  long lVar2;
  int iVar3;
  code *pcVar4;
  long lVar5;
  long local_68;
  
  if (sqlite3Autoext_0 != 0) {
    lVar5 = 0;
    do {
      if (sqlite3Autoext_0 <= (uint)lVar5) {
        return;
      }
      pcVar4 = *(code **)(sqlite3Autoext_1 + lVar5 * 8);
      local_68 = 0;
      if (pcVar4 == (code *)0x0) {
        bVar1 = true;
      }
      else {
        iVar3 = (*pcVar4)(param_1,&local_68,0);
        bVar1 = iVar3 == 0;
        lVar2 = local_68;
        if (!bVar1) {
          sqlite3ErrorWithMsg(param_1,iVar3,"automatic extension loading failed: %s",local_68);
          lVar2 = local_68;
        }
        if (lVar2 != 0) {
          local_68 = lVar2;
          if (sqlite3Config != 0) {
            iVar3 = (*DAT_01118580)(lVar2);
            sqlite3Stat = sqlite3Stat - iVar3;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(lVar2);
        }
      }
      lVar5 = lVar5 + 1;
    } while (bVar1);
  }
  return;
}

