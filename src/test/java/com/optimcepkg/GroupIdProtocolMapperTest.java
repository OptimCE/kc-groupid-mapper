package com.optimcepkg;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.keycloak.models.GroupModel;
import org.keycloak.models.ProtocolMapperModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.representations.AccessToken;

/**
 * The claim the gateway forwards as x-user-orgs: crm-backend authorises every
 * community-scoped request from it, so its shape is the contract under test.
 * The realm configures the mapper with claimName=orgs, orgsRootPath=/ and
 * rolesMode=loose (keycloak/realm/dev-config.template.json).
 */
class GroupIdProtocolMapperTest {

    private final GroupIdProtocolMapper mapper = new GroupIdProtocolMapper();

    // --- fixtures -----------------------------------------------------------

    private static GroupModel group(String id, String name, GroupModel parent) {
        GroupModel g = mock(GroupModel.class);
        when(g.getId()).thenReturn(id);
        when(g.getName()).thenReturn(name);
        when(g.getParent()).thenReturn(parent);
        return g;
    }

    private static ProtocolMapperModel config(String claim, String root, String mode) {
        Map<String, String> cfg = new HashMap<>();
        if (claim != null) cfg.put(GroupIdProtocolMapper.CONF_CLAIM_NAME, claim);
        if (root != null) cfg.put(GroupIdProtocolMapper.CONF_ORGS_ROOT_PATH, root);
        if (mode != null) cfg.put(GroupIdProtocolMapper.CONF_ROLES_MODE, mode);
        ProtocolMapperModel model = new ProtocolMapperModel();
        model.setConfig(cfg);
        return model;
    }

    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> orgs(ProtocolMapperModel model, GroupModel... memberOf) {
        UserModel user = mock(UserModel.class);
        when(user.getGroupsStream()).thenAnswer(inv -> Stream.of(memberOf));
        UserSessionModel session = mock(UserSessionModel.class);
        when(session.getUser()).thenReturn(user);

        AccessToken token = new AccessToken();
        mapper.setClaim(token, model, session, null, null);

        String claim = model.getConfig().getOrDefault(GroupIdProtocolMapper.CONF_CLAIM_NAME, "");
        Object value = token.getOtherClaims().get(claim);
        assertTrue(value instanceof List, "claim '" + claim + "' must always be a list");
        return (List<Map<String, Object>>) value;
    }

    private static Map<String, Object> entry(String orgId, String orgPath, String... roles) {
        Map<String, Object> m = new java.util.LinkedHashMap<>();
        m.put("orgId", orgId);
        m.put("orgPath", orgPath);
        m.put("roles", List.of(roles));
        return m;
    }

    // --- the realm's own configuration (loose, root "/") ---------------------

    @Test
    void looseMode_roleSubgroupOfACommunity_givesThatCommunityWithTheRole() {
        GroupModel community = group("c-1", "Test Community", null);
        GroupModel admin = group("g-admin", "ADMIN", community);

        assertEquals(List.of(entry("c-1", "/Test Community", "ADMIN")),
                orgs(config("orgs", "/", "loose"), admin));
    }

    @Test
    void looseMode_alsoAcceptsTheRolesFolderLayout() {
        GroupModel community = group("c-1", "Org", null);
        GroupModel rolesFolder = group("g-roles", "roles", community);
        GroupModel manager = group("g-manager", "MANAGER", rolesFolder);

        assertEquals(List.of(entry("c-1", "/Org", "MANAGER")),
                orgs(config("orgs", "/", "loose"), manager));
    }

    @Test
    void membershipOfTheCommunityRootOnly_givesNoRoles() {
        GroupModel community = group("c-1", "Org", null);

        assertEquals(List.of(entry("c-1", "/Org")),
                orgs(config("orgs", "/", "loose"), community));
    }

    @Test
    void twoCommunities_keepMembershipOrder_andDeduplicateRoles() {
        GroupModel a = group("c-a", "A", null);
        GroupModel aAdmin = group("g-a-admin", "ADMIN", a);
        GroupModel aRoles = group("g-a-roles", "roles", a);
        GroupModel aRolesAdmin = group("g-a-roles-admin", "ADMIN", aRoles);
        GroupModel b = group("c-b", "B", null);
        GroupModel bMember = group("g-b-member", "MEMBER", b);

        assertEquals(List.of(entry("c-a", "/A", "ADMIN"), entry("c-b", "/B", "MEMBER")),
                orgs(config("orgs", "/", "loose"), aAdmin, bMember, aRolesAdmin));
    }

    @Test
    void noGroups_givesAnEmptyList() {
        assertEquals(List.of(), orgs(config("orgs", "/", "loose")));
    }

    // --- strict mode and a non-root orgs path ---------------------------------

    @Test
    void strictMode_ignoresARoleOutsideTheRolesFolder() {
        GroupModel community = group("c-1", "Org", null);
        GroupModel directAdmin = group("g-admin", "ADMIN", community);
        GroupModel rolesFolder = group("g-roles", "roles", community);
        GroupModel member = group("g-member", "MEMBER", rolesFolder);

        assertEquals(List.of(entry("c-1", "/Org", "MEMBER")),
                orgs(config("orgs", "/", "strict"), directAdmin, member));
    }

    @Test
    void strictIsTheDefaultMode() {
        GroupModel community = group("c-1", "Org", null);
        GroupModel directAdmin = group("g-admin", "ADMIN", community);

        assertEquals(List.of(entry("c-1", "/Org")),
                orgs(config("orgs", "/", null), directAdmin));
    }

    @Test
    void orgsRootPath_onlyCountsGroupsBelowIt() {
        GroupModel orgsRoot = group("r", "orgs", null);
        GroupModel x = group("c-x", "X", orgsRoot);
        GroupModel xRoles = group("g-x-roles", "roles", x);
        GroupModel xAdmin = group("g-x-admin", "ADMIN", xRoles);
        GroupModel other = group("o", "other", null);
        GroupModel y = group("c-y", "Y", other);
        GroupModel yAdmin = group("g-y-admin", "ADMIN", y);

        assertEquals(List.of(entry("c-x", "/orgs/X", "ADMIN")),
                orgs(config("orgs", "/orgs", "strict"), xAdmin, yAdmin));
    }

    @Test
    void orgsRootPath_isNormalised() {
        GroupModel orgsRoot = group("r", "orgs", null);
        GroupModel x = group("c-x", "X", orgsRoot);

        assertEquals(List.of(entry("c-x", "/orgs/X")),
                orgs(config("orgs", "orgs/", "strict"), x));
    }
}
