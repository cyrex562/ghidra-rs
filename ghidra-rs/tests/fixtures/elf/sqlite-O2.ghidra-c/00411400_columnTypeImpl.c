
char * columnTypeImpl(undefined8 *param_1,char *param_2)

{
  int *piVar1;
  long lVar2;
  int iVar3;
  char *pcVar4;
  size_t sVar5;
  int *piVar6;
  undefined8 *puVar7;
  int iVar8;
  long in_FS_OFFSET;
  undefined8 local_48;
  undefined8 uStack_40;
  undefined8 *local_30;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  pcVar4 = (char *)0x0;
  if (*param_2 == -0x77) {
    local_48 = *param_1;
    uStack_40 = *(undefined8 *)(*(long *)(param_2 + 0x20) + 0x28);
    local_30 = param_1;
    pcVar4 = (char *)columnTypeImpl(&local_48,
                                    *(undefined8 *)(*(long *)(*(long *)(param_2 + 0x20) + 0x20) + 8)
                                   );
  }
  else if (*param_2 == -0x5a) {
    do {
      piVar1 = (int *)param_1[1];
      while (iVar8 = *piVar1, 0 < iVar8) {
        piVar6 = piVar1 + 0x12;
        iVar3 = 0;
        while (*(int *)(param_2 + 0x2c) != *piVar6) {
          iVar3 = iVar3 + 1;
          piVar6 = piVar6 + 0x1c;
          if (iVar8 == iVar3) goto LAB_004114e0;
        }
        if (iVar8 <= iVar3) break;
        lVar2 = *(long *)(piVar1 + (long)iVar3 * 0x1c + 0xc);
        if (*(long *)(piVar1 + (long)iVar3 * 0x1c + 10) != 0) {
          iVar8 = (int)*(short *)(param_2 + 0x30);
          if (lVar2 == 0) {
            if (iVar8 < 0) {
              pcVar4 = "INTEGER";
            }
            else {
              puVar7 = (undefined8 *)
                       ((long)*(short *)(param_2 + 0x30) * 0x10 +
                       *(long *)(*(long *)(piVar1 + (long)iVar3 * 0x1c + 10) + 8));
              if ((*(byte *)((long)puVar7 + 0xe) & 4) == 0) {
                pcVar4 = (char *)0x0;
                if (0xf < *(byte *)(puVar7 + 1)) {
                  pcVar4 = (&sqlite3StdType)[(int)((*(byte *)(puVar7 + 1) >> 4) - 1)];
                }
              }
              else {
                pcVar4 = (char *)*puVar7;
                sVar5 = strlen(pcVar4);
                pcVar4 = pcVar4 + sVar5 + 1;
              }
            }
          }
          else {
            if ((**(int **)(lVar2 + 0x20) <= iVar8) || (iVar8 < 0)) goto LAB_004114ed;
            local_48 = *param_1;
            uStack_40 = *(undefined8 *)(lVar2 + 0x28);
            local_30 = param_1;
            pcVar4 = (char *)columnTypeImpl(&local_48,
                                            *(undefined8 *)
                                             (*(int **)(lVar2 + 0x20) + (long)iVar8 * 6 + 2));
          }
          goto LAB_004114c0;
        }
      }
LAB_004114e0:
      param_1 = (undefined8 *)param_1[3];
    } while (param_1 != (undefined8 *)0x0);
LAB_004114ed:
    pcVar4 = (char *)0x0;
  }
LAB_004114c0:
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return pcVar4;
}

