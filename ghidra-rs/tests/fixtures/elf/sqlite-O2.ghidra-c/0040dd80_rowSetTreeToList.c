
void rowSetTreeToList(long param_1,long *param_2,long *param_3)

{
  long lVar1;
  long lVar2;
  long lVar3;
  long lVar4;
  long lVar5;
  long lVar6;
  long lVar7;
  long lVar8;
  long lVar9;
  long lVar10;
  long in_FS_OFFSET;
  long local_48;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  while (lVar3 = *(long *)(param_1 + 0x10), lVar3 == 0) {
    *param_2 = param_1;
    lVar3 = *(long *)(param_1 + 8);
    if (lVar3 == 0) {
LAB_0040dfac:
      *param_3 = param_1;
      if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
        __stack_chk_fail();
      }
      return;
    }
LAB_0040e000:
    param_2 = (long *)(param_1 + 8);
    param_1 = lVar3;
  }
  lVar8 = *(long *)(lVar3 + 0x10);
  if (lVar8 == 0) goto LAB_0040df93;
LAB_0040ddbf:
  lVar4 = *(long *)(lVar8 + 0x10);
  if (lVar4 == 0) goto LAB_0040df66;
LAB_0040ddcc:
  lVar10 = *(long *)(lVar4 + 0x10);
  if (lVar10 == 0) goto LAB_0040df39;
LAB_0040ddd9:
  lVar9 = *(long *)(lVar10 + 0x10);
  if (lVar9 == 0) goto LAB_0040df0c;
LAB_0040dde6:
  lVar5 = *(long *)(lVar9 + 0x10);
  if (lVar5 == 0) goto LAB_0040dedf;
LAB_0040ddf3:
  lVar6 = *(long *)(lVar5 + 0x10);
  if (*(long *)(lVar5 + 0x10) == 0) goto LAB_0040deb2;
  do {
    while( true ) {
      lVar2 = *(long *)(lVar6 + 0x10);
      if (lVar2 != 0) {
        lVar7 = *(long *)(lVar2 + 0x10);
        if (lVar7 == 0) goto LAB_0040de72;
        do {
          rowSetTreeToList(lVar7,param_2,&local_48);
          *(long *)(local_48 + 8) = lVar2;
          lVar1 = *(long *)(lVar2 + 8);
          lVar7 = lVar2;
          while( true ) {
            lVar2 = lVar1;
            if (lVar2 == 0) {
              *(long *)(lVar7 + 8) = lVar6;
              lVar2 = *(long *)(lVar6 + 8);
              if (lVar2 != 0) goto LAB_0040dfe8;
              goto LAB_0040de91;
            }
            param_2 = (long *)(lVar7 + 8);
            lVar7 = *(long *)(lVar2 + 0x10);
            if (lVar7 != 0) break;
LAB_0040de72:
            *param_2 = lVar2;
            lVar1 = *(long *)(lVar2 + 8);
            lVar7 = lVar2;
          }
        } while( true );
      }
      *param_2 = lVar6;
      lVar2 = *(long *)(lVar6 + 8);
      if (lVar2 == 0) break;
LAB_0040dfe8:
      param_2 = (long *)(lVar6 + 8);
      lVar6 = lVar2;
    }
LAB_0040de91:
    *(long *)(lVar6 + 8) = lVar5;
    lVar2 = *(long *)(lVar5 + 8);
    lVar6 = lVar5;
    while( true ) {
      lVar5 = lVar2;
      if (lVar5 == 0) {
        *(long *)(lVar6 + 8) = lVar9;
        lVar6 = *(long *)(lVar9 + 8);
        lVar5 = lVar9;
        goto joined_r0x0040dec9;
      }
      param_2 = (long *)(lVar6 + 8);
      lVar6 = *(long *)(lVar5 + 0x10);
      if (*(long *)(lVar5 + 0x10) != 0) break;
LAB_0040deb2:
      *param_2 = lVar5;
      lVar2 = *(long *)(lVar5 + 8);
      lVar6 = lVar5;
    }
  } while( true );
joined_r0x0040dec9:
  lVar9 = lVar6;
  if (lVar9 == 0) {
    *(long *)(lVar5 + 8) = lVar10;
    lVar5 = *(long *)(lVar10 + 8);
    lVar9 = lVar10;
    goto joined_r0x0040def6;
  }
  param_2 = (long *)(lVar5 + 8);
  lVar5 = *(long *)(lVar9 + 0x10);
  if (lVar5 != 0) goto LAB_0040ddf3;
LAB_0040dedf:
  *param_2 = lVar9;
  lVar6 = *(long *)(lVar9 + 8);
  lVar5 = lVar9;
  goto joined_r0x0040dec9;
joined_r0x0040def6:
  lVar10 = lVar5;
  if (lVar10 == 0) {
    *(long *)(lVar9 + 8) = lVar4;
    lVar9 = *(long *)(lVar4 + 8);
    lVar10 = lVar4;
    goto joined_r0x0040df23;
  }
  param_2 = (long *)(lVar9 + 8);
  lVar9 = *(long *)(lVar10 + 0x10);
  if (lVar9 != 0) goto LAB_0040dde6;
LAB_0040df0c:
  *param_2 = lVar10;
  lVar5 = *(long *)(lVar10 + 8);
  lVar9 = lVar10;
  goto joined_r0x0040def6;
joined_r0x0040df23:
  lVar4 = lVar9;
  if (lVar4 == 0) {
    *(long *)(lVar10 + 8) = lVar8;
    lVar10 = *(long *)(lVar8 + 8);
    lVar4 = lVar8;
    goto joined_r0x0040df50;
  }
  param_2 = (long *)(lVar10 + 8);
  lVar10 = *(long *)(lVar4 + 0x10);
  if (lVar10 != 0) goto LAB_0040ddd9;
LAB_0040df39:
  *param_2 = lVar4;
  lVar9 = *(long *)(lVar4 + 8);
  lVar10 = lVar4;
  goto joined_r0x0040df23;
joined_r0x0040df50:
  lVar8 = lVar10;
  if (lVar8 == 0) {
    *(long *)(lVar4 + 8) = lVar3;
    lVar4 = *(long *)(lVar3 + 8);
    lVar8 = lVar3;
    goto joined_r0x0040df7d;
  }
  param_2 = (long *)(lVar4 + 8);
  lVar4 = *(long *)(lVar8 + 0x10);
  if (lVar4 != 0) goto LAB_0040ddcc;
LAB_0040df66:
  *param_2 = lVar8;
  lVar10 = *(long *)(lVar8 + 8);
  lVar4 = lVar8;
  goto joined_r0x0040df50;
joined_r0x0040df7d:
  lVar3 = lVar4;
  if (lVar3 == 0) {
    *(long *)(lVar8 + 8) = param_1;
    lVar3 = *(long *)(param_1 + 8);
    if (lVar3 != 0) goto LAB_0040e000;
    goto LAB_0040dfac;
  }
  param_2 = (long *)(lVar8 + 8);
  lVar8 = *(long *)(lVar3 + 0x10);
  if (lVar8 != 0) goto LAB_0040ddbf;
LAB_0040df93:
  *param_2 = lVar3;
  lVar4 = *(long *)(lVar3 + 8);
  lVar8 = lVar3;
  goto joined_r0x0040df7d;
}

