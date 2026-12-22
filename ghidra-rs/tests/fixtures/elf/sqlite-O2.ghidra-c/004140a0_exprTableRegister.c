
long exprTableRegister(long *param_1,long param_2,int param_3,short param_4)

{
  char cVar1;
  long lVar2;
  long lVar3;
  undefined8 *puVar4;
  char *pcVar5;
  char *pcVar6;
  long in_FS_OFFSET;
  undefined8 local_58;
  undefined4 local_50;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  lVar3 = *param_1;
  local_50 = 0;
  local_58 = 0;
  lVar2 = sqlite3ExprAlloc(lVar3,0xaf,&local_58,0);
  if (lVar2 != 0) {
    if ((-1 < param_4) && (*(short *)(param_2 + 0x34) != param_4)) {
      puVar4 = (undefined8 *)((long)param_4 * 0x10 + *(long *)(param_2 + 8));
      if ((*(byte *)(param_2 + 0x30) & 0x20) != 0) {
        param_4 = sqlite3TableColumnToStorage_part_0(param_2,(int)param_4);
      }
      *(int *)(lVar2 + 0x2c) = param_4 + 1 + param_3;
      *(undefined1 *)(lVar2 + 1) = *(undefined1 *)((long)puVar4 + 9);
      if ((*(ushort *)((long)puVar4 + 0xe) & 0x200) == 0) {
        pcVar6 = (char *)**(undefined8 **)(lVar3 + 0x10);
      }
      else {
        pcVar5 = (char *)*puVar4;
        cVar1 = *pcVar5;
        while (cVar1 != '\0') {
          pcVar5 = pcVar5 + 1;
          cVar1 = *pcVar5;
        }
        pcVar6 = pcVar5;
        if ((*(ushort *)((long)puVar4 + 0xe) & 4) != 0) {
          do {
            pcVar6 = pcVar5 + 1;
            if (pcVar5[1] == '\0') break;
            pcVar5 = pcVar5 + 2;
            pcVar6 = pcVar5;
          } while (*pcVar5 != '\0');
        }
        pcVar6 = pcVar6 + 1;
      }
      if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
        lVar3 = sqlite3ExprAddCollateString(param_1,lVar2,pcVar6);
        return lVar3;
      }
      goto LAB_00414201;
    }
    *(int *)(lVar2 + 0x2c) = param_3;
    *(undefined1 *)(lVar2 + 1) = 0x44;
  }
  if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
    return lVar2;
  }
LAB_00414201:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

