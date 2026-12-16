
void pop_arg(arg *arg,int type,va_list *ap)

{
  byte bVar1;
  int *piVar2;
  uint *puVar3;
  uintmax_t *puVar4;
  uint uVar5;
  int iVar6;
  void *pvVar7;
  uchar uVar8;
  
  if (0x11 < type) {
    if (type < 0x16) {
      if (type < 0x14) {
        if (type == 0x12) {
          bVar1 = (*ap)[0].gpr;
          if (bVar1 < 8) {
            uVar8 = bVar1 + 1;
            pvVar7 = (void *)((int)(*ap)[0].reg_save_area + (bVar1 & 0x3f) * 4);
          }
          else {
            pvVar7 = (*ap)[0].overflow_arg_area;
            (*ap)[0].overflow_arg_area = (void *)((int)pvVar7 + 4);
            uVar8 = '\b';
          }
          (*ap)[0].gpr = uVar8;
          uVar5 = (uint)*(byte *)((int)pvVar7 + 3);
          goto LAB_00025cbc;
        }
        if (type != 0x13) {
          return;
        }
      }
      else {
        if (type == 0x14) goto LAB_00025bfc;
        if (type != 0x15) {
          return;
        }
      }
    }
    else {
      if (0x17 < type) {
        if (type != 0x18) {
          if ((type != 0x19) && (type != 0x1a)) {
            return;
          }
          bVar1 = (*ap)[0].fpr;
          if (bVar1 < 8) {
            uVar8 = bVar1 + 1;
            puVar4 = (uintmax_t *)((int)(*ap)[0].reg_save_area + (bVar1 & 0x1f) * 8 + 0x20);
          }
          else {
            puVar4 = (uintmax_t *)((int)(*ap)[0].overflow_arg_area + 7U & 0xfffffff8);
            (*ap)[0].overflow_arg_area = puVar4 + 1;
            uVar8 = '\b';
          }
          (*ap)[0].fpr = uVar8;
          arg->i = *puVar4;
          return;
        }
        goto LAB_00025bfc;
      }
      if (type != 0x16) {
        if (type != 0x17) {
          return;
        }
        goto LAB_00025c2c;
      }
    }
LAB_00025c4c:
    uVar5 = (*ap)[0].gpr + 1;
    if ((uVar5 & 0xff) < 8) {
      piVar2 = (int *)((int)(*ap)[0].reg_save_area + (uVar5 * 4 & 0x18));
      uVar8 = ((byte)uVar5 & 6) + 2;
    }
    else {
      piVar2 = (int *)((int)(*ap)[0].overflow_arg_area + 7U & 0xfffffff8);
      (*ap)[0].overflow_arg_area = piVar2 + 2;
      uVar8 = '\b';
    }
    (*ap)[0].gpr = uVar8;
    pvVar7 = (void *)*piVar2;
    *(int *)((int)&arg->i + 4) = piVar2[1];
    goto LAB_00025e20;
  }
  if (type < 0xd) {
    if (10 < type) {
      if (type != 0xb) {
        if (type != 0xc) {
          return;
        }
        goto LAB_00025c4c;
      }
LAB_00025bfc:
      bVar1 = (*ap)[0].gpr;
      if (bVar1 < 8) {
        uVar8 = bVar1 + 1;
        puVar3 = (uint *)((int)(*ap)[0].reg_save_area + (bVar1 & 0x3f) * 4);
      }
      else {
        puVar3 = (*ap)[0].overflow_arg_area;
        (*ap)[0].overflow_arg_area = puVar3 + 1;
        uVar8 = '\b';
      }
      (*ap)[0].gpr = uVar8;
      uVar5 = *puVar3;
LAB_00025cbc:
      *(uint *)((int)&arg->i + 4) = uVar5;
      pvVar7 = (void *)0x0;
      goto LAB_00025e20;
    }
    if (type == 9) {
      bVar1 = (*ap)[0].gpr;
      if (bVar1 < 8) {
        uVar8 = bVar1 + 1;
        piVar2 = (int *)((int)(*ap)[0].reg_save_area + (bVar1 & 0x3f) * 4);
      }
      else {
        piVar2 = (*ap)[0].overflow_arg_area;
        (*ap)[0].overflow_arg_area = piVar2 + 1;
        uVar8 = '\b';
      }
      (*ap)[0].gpr = uVar8;
      pvVar7 = (void *)*piVar2;
      goto LAB_00025e20;
    }
    if (type != 10) {
      return;
    }
LAB_00025c2c:
    bVar1 = (*ap)[0].gpr;
    if (bVar1 < 8) {
      uVar8 = bVar1 + 1;
      piVar2 = (int *)((int)(*ap)[0].reg_save_area + (bVar1 & 0x3f) * 4);
    }
    else {
      piVar2 = (*ap)[0].overflow_arg_area;
      (*ap)[0].overflow_arg_area = piVar2 + 1;
      uVar8 = '\b';
    }
    (*ap)[0].gpr = uVar8;
    iVar6 = *piVar2;
  }
  else {
    if (type < 0xf) {
      if (type != 0xd) {
        if (type != 0xe) {
          return;
        }
        goto LAB_00025bfc;
      }
      goto LAB_00025c2c;
    }
    if (type == 0xf) {
      bVar1 = (*ap)[0].gpr;
      if (bVar1 < 8) {
        uVar8 = bVar1 + 1;
        pvVar7 = (void *)((int)(*ap)[0].reg_save_area + (bVar1 & 0x3f) * 4);
      }
      else {
        pvVar7 = (*ap)[0].overflow_arg_area;
        (*ap)[0].overflow_arg_area = (void *)((int)pvVar7 + 4);
        uVar8 = '\b';
      }
      (*ap)[0].gpr = uVar8;
      iVar6 = (int)*(short *)((int)pvVar7 + 2);
    }
    else {
      if (type == 0x10) {
        bVar1 = (*ap)[0].gpr;
        if (bVar1 < 8) {
          uVar8 = bVar1 + 1;
          pvVar7 = (void *)((int)(*ap)[0].reg_save_area + (bVar1 & 0x3f) * 4);
        }
        else {
          pvVar7 = (*ap)[0].overflow_arg_area;
          (*ap)[0].overflow_arg_area = (void *)((int)pvVar7 + 4);
          uVar8 = '\b';
        }
        (*ap)[0].gpr = uVar8;
        uVar5 = (uint)*(ushort *)((int)pvVar7 + 2);
        goto LAB_00025cbc;
      }
      if (type != 0x11) {
        return;
      }
      bVar1 = (*ap)[0].gpr;
      if (bVar1 < 8) {
        uVar8 = bVar1 + 1;
        pvVar7 = (void *)((int)(*ap)[0].reg_save_area + (bVar1 & 0x3f) * 4);
      }
      else {
        pvVar7 = (*ap)[0].overflow_arg_area;
        (*ap)[0].overflow_arg_area = (void *)((int)pvVar7 + 4);
        uVar8 = '\b';
      }
      (*ap)[0].gpr = uVar8;
      iVar6 = (int)*(char *)((int)pvVar7 + 3);
    }
  }
  *(int *)((int)&arg->i + 4) = iVar6;
  pvVar7 = (void *)(iVar6 >> 0x1f);
LAB_00025e20:
  arg->p = pvVar7;
  return;
}

