-- name: AssignClientRole :exec
INSERT INTO yauth_client_role_assignments (id, client_id, role, group_id, user_id, created_at)
VALUES ($1, $2, $3, $4, $5, $6);

-- name: UnassignClientRole :exec
DELETE FROM yauth_client_role_assignments WHERE id = $1;

-- name: ListClientRoleAssignments :many
SELECT * FROM yauth_client_role_assignments WHERE client_id = $1 ORDER BY role;

-- name: ResolveUserRolesForClient :many
-- A group grants nothing while the user's membership in its org is not active.
SELECT DISTINCT cra.role FROM yauth_client_role_assignments cra
WHERE cra.client_id = $1 AND (
  cra.user_id = $2
  OR cra.group_id IN (
    SELECT gm.group_id FROM yauth_group_members gm
    WHERE gm.user_id = $2
      AND NOT EXISTS (
        SELECT 1 FROM yauth_groups g
        JOIN yauth_memberships m ON m.organization_id = g.organization_id
        WHERE g.id = gm.group_id AND m.user_id = gm.user_id AND m.status <> 'active'
      )
  )
)
ORDER BY cra.role;
