
void * ___cxa_demangle(long *param_1,void *param_2,ulong *param_3,undefined4 *param_4)

{
  long *plVar1;
  bool bVar2;
  undefined8 *puVar3;
  size_t sVar4;
  Node *pNVar5;
  undefined8 *puVar6;
  long lVar7;
  undefined4 uVar8;
  long lVar9;
  ulong uVar10;
  long *plVar11;
  void *pvVar12;
  long *local_13b8;
  long *local_13b0;
  undefined1 *local_13a8;
  undefined1 *local_13a0;
  undefined8 **local_1398;
  undefined1 local_1390 [256];
  undefined8 *local_1290;
  undefined8 *local_1288;
  undefined8 **local_1280;
  undefined8 local_1278;
  undefined8 uStack_1270;
  undefined8 local_1268;
  undefined8 uStack_1260;
  undefined8 local_1258;
  undefined8 uStack_1250;
  undefined8 local_1248;
  undefined8 uStack_1240;
  undefined8 local_1238;
  undefined8 uStack_1230;
  undefined8 local_1228;
  undefined8 uStack_1220;
  undefined8 local_1218;
  undefined8 uStack_1210;
  undefined8 local_1208;
  undefined8 uStack_1200;
  undefined8 local_11f8;
  undefined8 uStack_11f0;
  undefined8 local_11e8;
  undefined8 uStack_11e0;
  undefined8 local_11d8;
  undefined8 uStack_11d0;
  undefined8 local_11c8;
  undefined8 uStack_11c0;
  undefined8 local_11b8;
  undefined8 uStack_11b0;
  undefined8 local_11a8;
  undefined8 uStack_11a0;
  undefined8 local_1198;
  undefined8 uStack_1190;
  undefined8 local_1188;
  undefined8 uStack_1180;
  undefined8 *local_1178;
  undefined8 *local_1170;
  undefined8 **local_1168;
  undefined8 local_1160;
  undefined8 local_1158;
  undefined8 local_1150;
  undefined8 local_1148;
  undefined8 local_1140;
  undefined8 local_1138;
  undefined8 local_1130;
  undefined8 local_1128;
  undefined8 *local_1120;
  undefined8 *local_1118;
  undefined8 **local_1110;
  undefined8 local_1108;
  undefined8 uStack_1100;
  undefined8 local_10f8;
  undefined8 uStack_10f0;
  undefined8 *local_10e8;
  undefined8 *local_10e0;
  undefined2 *local_10d8;
  undefined8 local_10d0;
  undefined8 local_10c8;
  undefined8 local_10c0;
  undefined8 local_10b8;
  undefined2 local_10b0;
  undefined1 local_10ae;
  undefined8 local_10a8;
  undefined8 local_10a0;
  undefined4 local_1098;
  undefined8 local_1088;
  undefined8 uStack_1080;
  undefined8 *local_88;
  Node *local_78;
  long *local_70;
  ulong *local_68;
  Node *local_60;
  void *local_58;
  ulong local_50;
  size_t local_48;
  undefined8 local_40;
  undefined4 local_38;
  undefined1 local_34;
  
  if ((param_1 == (long *)0x0) || (param_3 == (ulong *)0x0 && param_2 != (void *)0x0)) {
    if (param_4 != (undefined4 *)0x0) {
      *param_4 = 0xfffffffd;
    }
    return (void *)0x0;
  }
  local_68 = param_3;
  sVar4 = _strlen((char *)param_1);
  local_13b0 = (long *)(sVar4 + (long)param_1);
  local_13a8 = local_1390;
  local_1398 = &local_1290;
  local_13b8 = param_1;
  local_13a0 = local_13a8;
  ___bzero(local_13a8,0x100);
  local_1290 = &local_1278;
  local_1280 = &local_1178;
  local_1278 = 0;
  uStack_1270 = 0;
  local_1268 = 0;
  uStack_1260 = 0;
  local_1258 = 0;
  uStack_1250 = 0;
  local_1248 = 0;
  uStack_1240 = 0;
  local_1238 = 0;
  uStack_1230 = 0;
  local_1228 = 0;
  uStack_1220 = 0;
  local_1218 = 0;
  uStack_1210 = 0;
  local_1208 = 0;
  uStack_1200 = 0;
  local_11f8 = 0;
  uStack_11f0 = 0;
  local_11e8 = 0;
  uStack_11e0 = 0;
  local_11d8 = 0;
  uStack_11d0 = 0;
  local_11c8 = 0;
  uStack_11c0 = 0;
  local_11b8 = 0;
  uStack_11b0 = 0;
  local_11a8 = 0;
  uStack_11a0 = 0;
  local_1198 = 0;
  uStack_1190 = 0;
  local_1188 = 0;
  uStack_1180 = 0;
  local_1178 = &local_1160;
  local_1168 = &local_1120;
  local_1160 = 0;
  local_1158 = 0;
  local_1150 = 0;
  local_1148 = 0;
  local_1140 = 0;
  local_1138 = 0;
  local_1130 = 0;
  local_1128 = 0;
  local_1120 = &local_1108;
  local_1110 = &local_10e8;
  local_1108 = 0;
  uStack_1100 = 0;
  local_10f8 = 0;
  uStack_10f0 = 0;
  local_10e8 = &local_10d0;
  local_10d8 = &local_10b0;
  local_10b8 = 0;
  local_10c0 = 0;
  local_10c8 = 0;
  local_10d0 = 0;
  local_10b0 = 1;
  local_10ae = 0;
  local_10a8 = 0xffffffffffffffff;
  local_1098 = 0;
  local_10a0 = 0;
  local_1088 = 0;
  uStack_1080 = 0;
  local_1288 = local_1290;
  local_1170 = local_1178;
  local_1118 = local_1120;
  local_10e0 = local_10e8;
  local_88 = &local_1088;
  if (sVar4 < 2) {
LAB_100003202:
    pNVar5 = (Node *)(anonymous_namespace)::itanium_demangle::
                     AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                     ::parseType((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                  *)&local_13b8);
    if (local_13b0 == local_13b8) {
joined_r0x0001000035bf:
      if (pNVar5 != (Node *)0x0) goto LAB_10000339d;
    }
    uVar8 = 0xfffffffe;
    pvVar12 = (void *)0x0;
  }
  else {
    if ((short)*param_1 != 0x5a5f) {
      if (sVar4 == 2) goto LAB_100003202;
      if (*(char *)((long)param_1 + 2) == 'Z' && (short)*param_1 == 0x5f5f) {
        lVar7 = 3;
        goto LAB_10000323b;
      }
      if (sVar4 < 4) goto LAB_100003202;
      if ((int)*param_1 == 0x5a5f5f5f) {
        lVar7 = 4;
      }
      else {
        if ((sVar4 == 4) || (*(char *)((long)param_1 + 4) != 'Z' || (int)*param_1 != 0x5f5f5f5f))
        goto LAB_100003202;
        lVar7 = 5;
      }
      local_13b8 = (long *)((long)param_1 + lVar7);
      local_60 = (Node *)(anonymous_namespace)::itanium_demangle::
                         AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                         ::parseEncoding(SUB81(&local_13b8,0));
      if (((local_60 != (Node *)0x0) && (0xc < (ulong)((long)local_13b0 - (long)local_13b8))) &&
         (*(long *)((long)local_13b8 + 5) == 0x656b6f766e695f6b && *local_13b8 == 0x695f6b636f6c625f
         )) {
        plVar1 = (long *)((long)local_13b8 + 0xd);
        if ((plVar1 == local_13b0) || (*(char *)plVar1 != '_')) {
          bVar2 = false;
          local_13b8 = plVar1;
        }
        else {
          bVar2 = true;
          local_13b8 = (long *)((long)local_13b8 + 0xe);
        }
        plVar1 = local_13b8;
        if (((local_13b0 != local_13b8) && (-1 < (long)(char)*local_13b8)) &&
           ((PTR___DefaultRuneLocale_100022038[(long)(char)*local_13b8 * 4 + 0x3d] & 4) != 0)) {
          do {
            if (((long)(char)*local_13b8 < 0) ||
               ((PTR___DefaultRuneLocale_100022038[(long)(char)*local_13b8 * 4 + 0x3d] & 4) == 0)) {
              plVar11 = local_13b8;
              goto LAB_1000035f5;
            }
            local_13b8 = (long *)((long)local_13b8 + 1);
          } while (local_13b8 != local_13b0);
          plVar11 = local_13b0;
LAB_1000035f5:
          bVar2 = (bool)(bVar2 & plVar11 == plVar1);
        }
        if (!bVar2) {
          if (local_13b0 != local_13b8) {
            if ((char)*local_13b8 != '.') goto LAB_100003392;
            local_13b8 = local_13b0;
          }
          pNVar5 = (anonymous_namespace)::itanium_demangle::
                   AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                   ::
                   make<(anonymous_namespace)::itanium_demangle::SpecialName,char_const(&)[34],(anonymous_namespace)::itanium_demangle::Node*&>
                             ((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                               *)&local_13b8,"invocation function for block in ",&local_60);
          goto joined_r0x0001000035bf;
        }
      }
LAB_100003392:
      pNVar5 = (Node *)0x0;
      goto joined_r0x0001000035bf;
    }
    lVar7 = 2;
LAB_10000323b:
    local_13b8 = (long *)((long)param_1 + lVar7);
    pNVar5 = (Node *)(anonymous_namespace)::itanium_demangle::
                     AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                     ::parseEncoding(SUB81(&local_13b8,0));
    puVar3 = local_88;
    uVar8 = 0xfffffffe;
    if (pNVar5 == (Node *)0x0) {
LAB_100003321:
      pvVar12 = (void *)0x0;
      goto LAB_100003470;
    }
    lVar7 = (long)local_13b0 - (long)local_13b8;
    if (lVar7 != 0) {
      if ((char)*local_13b8 != '.') goto LAB_100003321;
      lVar9 = local_88[1];
      if (lVar9 - 0xfc0U < 0xfffffffffffff010) {
        local_70 = local_13b8;
        local_78 = pNVar5;
        puVar6 = _malloc(0x1000);
        if (puVar6 == (undefined8 *)0x0) {
                    /* WARNING: Subroutine does not return */
          std::terminate();
        }
        *puVar6 = puVar3;
        puVar6[1] = 0;
        lVar9 = 0;
        pNVar5 = local_78;
        local_13b8 = local_70;
        local_88 = puVar6;
      }
      local_88[1] = lVar9 + 0x30;
      *(undefined1 *)((long)local_88 + lVar9 + 0x18) = 1;
      *(ushort *)((long)local_88 + lVar9 + 0x19) =
           *(ushort *)((long)local_88 + lVar9 + 0x19) & 0xf000 | 0x540;
      *(undefined ***)((long)local_88 + lVar9 + 0x10) = &PTR_hasRHSComponentSlow_1000257b8;
      *(Node **)((long)local_88 + lVar9 + 0x20) = pNVar5;
      pNVar5 = (Node *)((long)local_88 + lVar9 + 0x10);
      *(long **)((long)local_88 + lVar9 + 0x28) = local_13b8;
      *(long *)((long)local_88 + lVar9 + 0x30) = lVar7;
      local_13b8 = local_13b0;
    }
LAB_10000339d:
    if (param_2 == (void *)0x0) {
      local_48 = 0;
    }
    else {
      local_48 = *local_68;
    }
    local_60 = (Node *)&PTR__OutputBuffer_100023290;
    local_50 = 0;
    local_40 = 0xffffffffffffffff;
    local_38 = 0;
    local_34 = 0;
    local_58 = param_2;
    (**(code **)(*(long *)pNVar5 + 0x40))(pNVar5,&local_60);
    if ((*(ushort *)(pNVar5 + 9) & 0xc0) != 0x40) {
      (**(code **)(local_60 + 0x18))(&local_60,pNVar5);
    }
    uVar10 = local_50 + 1;
    if (local_48 < uVar10) {
      local_48 = local_48 * 2;
      if (local_48 <= local_50 + 0x3e1) {
        local_48 = local_50 + 0x3e1;
      }
      local_58 = _realloc(local_58,local_48);
      if (local_58 == (void *)0x0) {
                    /* WARNING: Subroutine does not return */
        _abort();
      }
      uVar10 = local_50 + 1;
    }
    *(undefined1 *)((long)local_58 + local_50) = 0;
    if (local_68 != (ulong *)0x0) {
      *local_68 = uVar10;
    }
    uVar8 = 0;
    pvVar12 = local_58;
    local_50 = uVar10;
  }
LAB_100003470:
  if (param_4 != (undefined4 *)0x0) {
    *param_4 = uVar8;
  }
  while (puVar3 = local_88, puVar3 != (undefined8 *)0x0) {
    local_88 = (undefined8 *)*puVar3;
    if (puVar3 != &local_1088) {
      _free(puVar3);
    }
  }
  local_1088 = 0;
  uStack_1080 = 0;
  local_88 = &local_1088;
  if (local_10e8 != &local_10d0) {
    _free(local_10e8);
  }
  if (local_1120 != &local_1108) {
    _free(local_1120);
  }
  if (local_1178 != &local_1160) {
    _free(local_1178);
  }
  if (local_1290 != &local_1278) {
    _free(local_1290);
  }
  if (local_13a8 != local_1390) {
    _free(local_13a8);
  }
  return pvVar12;
}

