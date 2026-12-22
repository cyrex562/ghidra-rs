
long * rowSetEntrySort(long *param_1)

{
  long lVar1;
  long *plVar2;
  long lVar3;
  long *plVar4;
  long *plVar5;
  long *plVar6;
  long lVar7;
  long **pplVar8;
  ulong uVar9;
  long in_FS_OFFSET;
  long lStack_178;
  long *local_170;
  long *local_158 [40];
  long *local_18;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  pplVar8 = local_158;
  for (lVar3 = 0x28; lVar3 != 0; lVar3 = lVar3 + -1) {
    *pplVar8 = (long *)0x0;
    pplVar8 = pplVar8 + 1;
  }
  plVar2 = (long *)0x0;
  if (param_1 == (long *)0x0) {
    plVar2 = (long *)0x0;
    local_158[1] = param_1;
  }
  else {
    do {
      while( true ) {
        plVar6 = param_1;
        param_1 = (long *)plVar6[1];
        plVar6[1] = 0;
        if (plVar2 == (long *)0x0) break;
        pplVar8 = local_158;
        uVar9 = 0;
        do {
          lVar3 = *plVar2;
          lVar7 = *plVar6;
          plVar4 = &lStack_178;
          while( true ) {
            plVar5 = plVar6;
            lVar1 = lVar3 - lVar7;
            while (lVar3 <= lVar7) {
              if (SBORROW8(lVar3,lVar7) != lVar1 < 0) {
                plVar4[1] = (long)plVar2;
                plVar4 = plVar2;
              }
              plVar2 = (long *)plVar2[1];
              if (plVar2 == (long *)0x0) {
                plVar4[1] = (long)plVar5;
                goto LAB_0040c5f4;
              }
              lVar3 = *plVar2;
              lVar1 = lVar3 - lVar7;
            }
            plVar4[1] = (long)plVar5;
            plVar6 = (long *)plVar5[1];
            if (plVar6 == (long *)0x0) break;
            lVar7 = *plVar6;
            plVar4 = plVar5;
          }
          plVar5[1] = (long)plVar2;
LAB_0040c5f4:
          *pplVar8 = (long *)0x0;
          plVar2 = pplVar8[1];
          pplVar8 = pplVar8 + 1;
          uVar9 = (ulong)((int)uVar9 + 1);
          plVar6 = local_170;
        } while (plVar2 != (long *)0x0);
        local_158[uVar9] = local_170;
        plVar2 = local_158[0];
        if (param_1 == (long *)0x0) goto LAB_0040c624;
      }
      plVar2 = plVar6;
      local_158[0] = plVar6;
    } while (param_1 != (long *)0x0);
LAB_0040c624:
    plVar2 = local_158[0];
  }
  pplVar8 = local_158 + 2;
  do {
    if (local_158[1] != (long *)0x0) {
      if (plVar2 == (long *)0x0) {
        if (pplVar8 == &local_18) {
LAB_0040c6ec:
          if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
            __stack_chk_fail();
          }
          return local_158[1];
        }
        plVar6 = *pplVar8;
        pplVar8 = pplVar8 + 1;
        plVar2 = local_158[1];
        if (plVar6 == (long *)0x0) goto joined_r0x0040c6c5;
      }
      else {
        plVar6 = local_158[1];
      }
      lVar3 = *plVar2;
      lVar7 = *plVar6;
      plVar4 = &lStack_178;
      while( true ) {
        lVar1 = lVar3 - lVar7;
        while (lVar3 <= lVar7) {
          if (SBORROW8(lVar3,lVar7) != lVar1 < 0) {
            plVar4[1] = (long)plVar2;
            plVar4 = plVar2;
          }
          plVar2 = (long *)plVar2[1];
          if (plVar2 == (long *)0x0) {
            plVar4[1] = (long)plVar6;
            plVar2 = local_170;
            goto joined_r0x0040c6c5;
          }
          lVar3 = *plVar2;
          lVar1 = lVar3 - lVar7;
        }
        plVar4[1] = (long)plVar6;
        plVar5 = (long *)plVar6[1];
        if (plVar5 == (long *)0x0) break;
        lVar7 = *plVar5;
        plVar4 = plVar6;
        plVar6 = plVar5;
      }
      plVar6[1] = (long)plVar2;
      plVar2 = local_170;
    }
joined_r0x0040c6c5:
    local_158[1] = plVar2;
    if (pplVar8 == &local_18) goto LAB_0040c6ec;
    plVar6 = *pplVar8;
    pplVar8 = pplVar8 + 1;
    plVar2 = local_158[1];
    local_158[1] = plVar6;
  } while( true );
}

