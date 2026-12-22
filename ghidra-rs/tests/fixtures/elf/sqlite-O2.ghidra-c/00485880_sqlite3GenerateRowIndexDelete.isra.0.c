
void sqlite3GenerateRowIndexDelete_isra_0
               (long param_1,long param_2,uint param_3,undefined4 param_4,int param_5,int *param_6,
               int param_7)

{
  long lVar1;
  undefined4 uVar2;
  long lVar3;
  long lVar4;
  undefined2 uVar5;
  long lVar6;
  int *piVar7;
  long in_FS_OFFSET;
  uint local_44;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if ((param_3 & 0x80) == 0) {
    if (param_2 != 0) {
      lVar6 = 0;
      goto LAB_00485917;
    }
  }
  else {
    lVar6 = param_2;
    if (param_2 != 0) {
      do {
        if ((*(byte *)(lVar6 + 99) & 3) == 2) break;
        lVar6 = *(long *)(lVar6 + 0x28);
      } while (lVar6 != 0);
LAB_00485917:
      lVar1 = *(long *)(param_1 + 0x10);
      uVar2 = 0xffffffff;
      lVar4 = 0;
      piVar7 = param_6;
      do {
        if (param_6 != (int *)0x0) {
          do {
            if (*piVar7 == 0) {
              param_2 = *(long *)(param_2 + 0x28);
            }
            else {
              if (lVar6 != param_2) goto LAB_00485951;
              param_2 = *(long *)(lVar6 + 0x28);
            }
            if (param_2 == 0) goto LAB_004858c0;
            param_5 = param_5 + 1;
            piVar7 = piVar7 + 1;
          } while( true );
        }
LAB_00485a29:
        if (lVar6 != param_2) {
          if (param_7 != param_5) goto LAB_00485958;
          param_2 = *(long *)(param_2 + 0x28);
          if (param_2 == 0) break;
          piVar7 = piVar7 + 1;
          param_5 = param_7 + 1;
          goto LAB_00485a29;
        }
        param_2 = *(long *)(lVar6 + 0x28);
        if (param_2 == 0) break;
        if (lVar6 == param_2) {
          if (lVar6 == 0) break;
          param_5 = param_5 + 2;
          piVar7 = piVar7 + 2;
          goto LAB_00485a29;
        }
        param_5 = param_5 + 1;
        piVar7 = piVar7 + 1;
LAB_00485951:
        lVar3 = lVar4;
        if (param_5 != param_7) {
LAB_00485958:
          lVar3 = param_2;
          uVar2 = sqlite3GenerateIndexKey(param_1,lVar3,param_4,0,1,&local_44,lVar4,uVar2);
          uVar5 = *(undefined2 *)(lVar3 + 0x60);
          if ((*(byte *)(lVar3 + 99) & 8) != 0) {
            uVar5 = *(undefined2 *)(lVar3 + 0x5e);
          }
          sqlite3VdbeAddOp3(lVar1,0x8a,param_5,uVar2,uVar5);
          if (0 < *(int *)(lVar1 + 0x98)) {
            *(undefined2 *)
             (*(long *)(lVar1 + 0x90) + ((long)*(int *)(lVar1 + 0x98) * 3 + -3) * 8 + 2) = 1;
          }
          if (local_44 != 0) {
            lVar4 = *(long *)(*(long *)(param_1 + 0x10) + 0x18);
            if (*(int *)(lVar4 + 0x44) + *(int *)(lVar4 + 0x48) < 0) {
              resizeResolveLabel();
            }
            else {
              *(undefined4 *)(*(long *)(lVar4 + 0x50) + (long)(int)~local_44 * 4) =
                   *(undefined4 *)(*(long *)(param_1 + 0x10) + 0x98);
            }
          }
          param_2 = lVar3;
        }
        param_2 = *(long *)(param_2 + 0x28);
        param_5 = param_5 + 1;
        piVar7 = piVar7 + 1;
        lVar4 = lVar3;
        if (param_2 == 0) break;
      } while( true );
    }
  }
LAB_004858c0:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

