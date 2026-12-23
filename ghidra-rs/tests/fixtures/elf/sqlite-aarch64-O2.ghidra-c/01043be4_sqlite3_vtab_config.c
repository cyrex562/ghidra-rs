
/* WARNING: Removing unreachable block (ram,0x01043d10) */
/* WARNING: Heritage AFTER dead removal. Example location: s0xffffffffffffff90 : 0x01043d1c */
/* WARNING: Restarted to delay deadcode elimination for space: stack */

undefined8 sqlite3_vtab_config(long param_1,int param_2)

{
  undefined4 uVar1;
  long *plVar2;
  undefined1 local_70;
  
  plVar2 = *(long **)(param_1 + 0x230);
  if (plVar2 == (long *)0x0) {
    uVar1 = 0x23959;
  }
  else {
    if (param_2 == 3) {
      *(undefined1 *)(*plVar2 + 0x1d) = 2;
      return 0;
    }
    if (param_2 == 2) {
      *(undefined1 *)(*plVar2 + 0x1d) = 0;
      return 0;
    }
    if (param_2 == 1) {
      *(undefined1 *)(*plVar2 + 0x1c) = local_70;
      return 0;
    }
    uVar1 = 0x2396b;
  }
  sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",uVar1,&DAT_01004379);
  *(undefined4 *)(param_1 + 0x50) = 0x15;
  sqlite3ErrorFinish(param_1,0x15);
  return 0x15;
}

