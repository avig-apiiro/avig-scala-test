package crypto.eddsa

import com.google.cloud.kms.v1.AsymmetricSignRequest
import com.google.cloud.kms.v1.CryptoKey
import com.google.cloud.kms.v1.CryptoKeyVersion
import com.google.cloud.kms.v1.CryptoKeyVersionName
import com.google.cloud.kms.v1.CryptoKeyVersionTemplate
import com.google.cloud.kms.v1.KeyManagementServiceClient
import com.google.cloud.kms.v1.KeyRingName
import com.google.crypto.tink.KeyTemplates
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.PublicKeySign
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.signature.Ed25519Parameters
import com.google.crypto.tink.signature.PredefinedSignatureParameters
import com.google.crypto.tink.signature.SignatureConfig
import com.google.crypto.tink.subtle.Ed25519Sign
import com.google.protobuf.ByteString
import com.goterl.lazysodium.LazySodiumJava
import com.goterl.lazysodium.SodiumJava
import com.goterl.lazysodium.interfaces.Sign
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.JWSObject
import com.nimbusds.jose.Payload
import com.nimbusds.jose.crypto.{Ed25519Signer => NimbusEd25519Signer}
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.gen.OctetKeyPairGenerator
import io.jsonwebtoken.Jwts
import io.jsonwebtoken.security.Jwks
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Security
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.EdECPrivateKeySpec
import java.security.spec.NamedParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Date
import net.i2p.crypto.eddsa.EdDSAEngine
import net.i2p.crypto.eddsa.EdDSAPrivateKey
import net.i2p.crypto.eddsa.spec.EdDSANamedCurveTable
import net.i2p.crypto.eddsa.spec.EdDSAPrivateKeySpec
import org.bouncycastle.bcpg.HashAlgorithmTags
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.bouncycastle.bcpg.PublicKeyPacket
import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator
import org.bouncycastle.crypto.generators.Ed448KeyPairGenerator
import org.bouncycastle.crypto.params.Ed25519KeyGenerationParameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed448KeyGenerationParameters
import org.bouncycastle.crypto.params.Ed448PrivateKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.crypto.signers.Ed25519ctxSigner
import org.bouncycastle.crypto.signers.Ed448Signer
import org.bouncycastle.crypto.signers.Ed448phSigner
import org.bouncycastle.jcajce.spec.EdDSAParameterSpec
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.math.ec.rfc8032.Ed25519
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPSignatureGenerator
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPContentSignerBuilder
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPKeyPair
import org.jose4j.jwk.OctetKeyPairJsonWebKey
import org.jose4j.jwk.OkpJwkGenerator
import org.jose4j.jws.AlgorithmIdentifiers
import org.jose4j.jws.JsonWebSignature
import pdi.jwt.Jwt
import pdi.jwt.JwtAlgorithm
import pdi.jwt.JwtClaim
import pdi.jwt.JwtHeader
import software.amazon.awssdk.core.SdkBytes
import software.amazon.awssdk.services.kms.KmsClient
import software.amazon.awssdk.services.kms.model.CreateKeyRequest
import software.amazon.awssdk.services.kms.model.KeySpec
import software.amazon.awssdk.services.kms.model.KeyUsageType
import software.amazon.awssdk.services.kms.model.MessageType
import software.amazon.awssdk.services.kms.model.SignRequest
import software.amazon.awssdk.services.kms.model.SigningAlgorithmSpec

object EdDsaSamples {
  private val message: Array[Byte] = "sample message".getBytes(StandardCharsets.UTF_8)
  private val signingContext: Array[Byte] = "sample context".getBytes(StandardCharsets.UTF_8)

  def eddsaWithJca(): Array[Byte] = {
    val keyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
    val signature = Signature.getInstance("Ed25519")
    signature.initSign(keyPair.getPrivate)
    signature.update(message)
    signature.sign()
  }

  def eddsaWithJcaNamedParameterSpec(): Array[Byte] = {
    val keyPairGenerator = KeyPairGenerator.getInstance("EdDSA")
    keyPairGenerator.initialize(new NamedParameterSpec("Ed448"))
    val keyPair = keyPairGenerator.generateKeyPair()
    val signature = Signature.getInstance("EdDSA")
    signature.initSign(keyPair.getPrivate)
    signature.update(message)
    signature.sign()
  }

  def eddsaWithJcaNamedParameterSpecConstant(): Array[Byte] = {
    val keyPairGenerator = KeyPairGenerator.getInstance("EdDSA")
    keyPairGenerator.initialize(NamedParameterSpec.ED25519)
    val keyPair = keyPairGenerator.generateKeyPair()
    val signature = Signature.getInstance("EdDSA")
    signature.initSign(keyPair.getPrivate)
    signature.update(message)
    signature.sign()
  }

  def eddsaWithJcaKeyFactory(pkcs8PrivateKey: Array[Byte]): Array[Byte] = {
    val privateKey = KeyFactory.getInstance("Ed25519").generatePrivate(new PKCS8EncodedKeySpec(pkcs8PrivateKey))
    val signature = Signature.getInstance("Ed25519")
    signature.initSign(privateKey)
    signature.update(message)
    signature.sign()
  }

  def eddsaWithJcaEdEcPrivateKeySpec(seed: Array[Byte]): Array[Byte] = {
    val privateKey = KeyFactory.getInstance("EdDSA").generatePrivate(new EdECPrivateKeySpec(NamedParameterSpec.ED448, seed))
    val signature = Signature.getInstance("Ed448")
    signature.initSign(privateKey)
    signature.update(message)
    signature.sign()
  }

  def eddsaWithJcaBouncyCastleProvider(): Array[Byte] = {
    Security.addProvider(new BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("EdDSA", "BC")
    keyPairGenerator.initialize(new EdDSAParameterSpec(EdDSAParameterSpec.Ed448))
    val keyPair = keyPairGenerator.generateKeyPair()
    val signature = Signature.getInstance("Ed448", "BC")
    signature.initSign(keyPair.getPrivate)
    signature.update(message)
    signature.sign()
  }

  def eddsaWithJcaBouncyCastleProviderEcGenParameterSpec(): Array[Byte] = {
    Security.addProvider(new BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("EdDSA", "BC")
    keyPairGenerator.initialize(new ECGenParameterSpec("Ed25519"))
    val keyPair = keyPairGenerator.generateKeyPair()
    val signature = Signature.getInstance("EdDSA", "BC")
    signature.initSign(keyPair.getPrivate)
    signature.update(message)
    signature.sign()
  }

  def eddsaWithBouncyCastleLightweight(): Array[Byte] = {
    val keyPairGenerator = new Ed25519KeyPairGenerator()
    keyPairGenerator.init(new Ed25519KeyGenerationParameters(new SecureRandom()))
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = new Ed25519Signer()
    signer.init(true, keyPair.getPrivate)
    signer.update(message, 0, message.length)
    signer.generateSignature()
  }

  def eddsaWithBouncyCastleLightweightEd448(): Array[Byte] = {
    val privateKey = new Ed448PrivateKeyParameters(new SecureRandom())
    val signer = new Ed448Signer(signingContext)
    signer.init(true, privateKey)
    signer.update(message, 0, message.length)
    signer.generateSignature()
  }

  def eddsaContextWithBouncyCastleLightweight(): Array[Byte] = {
    val privateKey = new Ed25519PrivateKeyParameters(new SecureRandom())
    val signer = new Ed25519ctxSigner(signingContext)
    signer.init(true, privateKey)
    signer.update(message, 0, message.length)
    signer.generateSignature()
  }

  def eddsaPrehashWithBouncyCastleLightweight(): Array[Byte] = {
    val keyPairGenerator = new Ed448KeyPairGenerator()
    keyPairGenerator.init(new Ed448KeyGenerationParameters(new SecureRandom()))
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = new Ed448phSigner(signingContext)
    signer.init(true, keyPair.getPrivate)
    signer.update(message, 0, message.length)
    signer.generateSignature()
  }

  def eddsaWithBouncyCastleRfc8032(): Array[Byte] = {
    val privateKey = new Array[Byte](Ed25519.SECRET_KEY_SIZE)
    Ed25519.generatePrivateKey(new SecureRandom(), privateKey)
    val publicKey = new Array[Byte](Ed25519.PUBLIC_KEY_SIZE)
    Ed25519.generatePublicKey(privateKey, 0, publicKey, 0)
    val signature = new Array[Byte](Ed25519.SIGNATURE_SIZE)
    Ed25519.sign(privateKey, 0, publicKey, 0, message, 0, message.length, signature, 0)
    signature
  }

  def eddsaWithBouncyCastleOpenPgp(): Array[Byte] = {
    Security.addProvider(new BouncyCastleProvider())
    val keyPair = KeyPairGenerator.getInstance("Ed25519", "BC").generateKeyPair()
    val pgpKeyPair = new JcaPGPKeyPair(PublicKeyPacket.VERSION_6, PublicKeyAlgorithmTags.Ed25519, keyPair, new Date())
    val contentSignerBuilder = new JcaPGPContentSignerBuilder(PublicKeyAlgorithmTags.Ed25519, HashAlgorithmTags.SHA512)
      .setProvider("BC")
    val signatureGenerator = new PGPSignatureGenerator(contentSignerBuilder, pgpKeyPair.getPublicKey)
    signatureGenerator.init(PGPSignature.BINARY_DOCUMENT, pgpKeyPair.getPrivateKey)
    signatureGenerator.update(message)
    signatureGenerator.generate().getEncoded
  }

  def eddsaWithGoogleTinkKeyTemplate(): Array[Byte] = {
    SignatureConfig.register()
    val privateHandle = KeysetHandle.generateNew(KeyTemplates.get("ED25519"))
    val signer = privateHandle.getPrimitive(RegistryConfiguration.get(), classOf[PublicKeySign])
    signer.sign(message)
  }

  def eddsaWithGoogleTinkParameters(): Array[Byte] = {
    SignatureConfig.register()
    val parameters = Ed25519Parameters.create(Ed25519Parameters.Variant.NO_PREFIX)
    val privateHandle = KeysetHandle.generateNew(parameters)
    val signer = privateHandle.getPrimitive(RegistryConfiguration.get(), classOf[PublicKeySign])
    signer.sign(message)
  }

  def eddsaWithGoogleTinkPredefinedParameters(): Array[Byte] = {
    SignatureConfig.register()
    val privateHandle = KeysetHandle.generateNew(PredefinedSignatureParameters.ED25519)
    val signer = privateHandle.getPrimitive(RegistryConfiguration.get(), classOf[PublicKeySign])
    signer.sign(message)
  }

  def eddsaWithGoogleTinkSubtle(): Array[Byte] = {
    val keyPair = Ed25519Sign.KeyPair.newKeyPair()
    val signer = new Ed25519Sign(keyPair.getPrivateKey)
    signer.sign(message)
  }

  def eddsaWithNimbusJoseJwt(): String = {
    val jwk = new OctetKeyPairGenerator(Curve.Ed25519).keyID("sample-key").generate()
    val header = new JWSHeader.Builder(JWSAlgorithm.Ed25519).keyID(jwk.getKeyID).build()
    val jwsObject = new JWSObject(header, new Payload("sample payload"))
    jwsObject.sign(new NimbusEd25519Signer(jwk))
    jwsObject.serialize()
  }

  def eddsaWithJjwt(): String = {
    val keyPair = Jwks.CRV.Ed25519.keyPair().build()
    Jwts.builder()
      .subject("sample-subject")
      .signWith(keyPair.getPrivate, Jwts.SIG.EdDSA)
      .compact()
  }

  def eddsaWithJose4j(): String = {
    val jwk = OkpJwkGenerator.generateJwk(OctetKeyPairJsonWebKey.SUBTYPE_ED25519)
    val jws = new JsonWebSignature()
    jws.setPayload("sample payload")
    jws.setKey(jwk.getPrivateKey)
    jws.setAlgorithmHeaderValue(AlgorithmIdentifiers.EDDSA)
    jws.getCompactSerialization
  }

  def eddsaWithJwtScala(privateKey: PrivateKey, publicKey: PublicKey): Boolean = {
    val token = Jwt.encode(JwtClaim("""{"sub":"sample-subject"}"""), privateKey, JwtAlgorithm.EdDSA)
    Jwt.isValid(token, publicKey, Seq(JwtAlgorithm.EdDSA))
  }

  def eddsaWithJwtScalaHeader(privateKey: PrivateKey): String = {
    Jwt.encode(JwtHeader(JwtAlgorithm.EdDSA), JwtClaim("""{"sub":"sample-subject"}"""), privateKey)
  }

  def eddsaWithI2pEddsa(seed: Array[Byte]): Array[Byte] = {
    val curveSpec = EdDSANamedCurveTable.getByName(EdDSANamedCurveTable.ED_25519)
    val privateKey = new EdDSAPrivateKey(new EdDSAPrivateKeySpec(seed, curveSpec))
    val engine = new EdDSAEngine(MessageDigest.getInstance(curveSpec.getHashAlgorithm))
    engine.initSign(privateKey)
    engine.update(message)
    engine.sign()
  }

  def eddsaWithLazysodium(): String = {
    val sign: Sign.Lazy = new LazySodiumJava(new SodiumJava())
    val keyPair = sign.cryptoSignKeypair()
    sign.cryptoSignDetached("sample message", keyPair.getSecretKey)
  }

  def eddsaWithLazysodiumNative(): Array[Byte] = {
    val sign: Sign.Native = new LazySodiumJava(new SodiumJava())
    val publicKey = new Array[Byte](Sign.ED25519_PUBLICKEYBYTES)
    val secretKey = new Array[Byte](Sign.ED25519_SECRETKEYBYTES)
    sign.cryptoSignKeypair(publicKey, secretKey)
    val signature = new Array[Byte](Sign.ED25519_BYTES)
    sign.cryptoSignDetached(signature, message, message.length.toLong, secretKey)
    signature
  }

  def eddsaWithAwsKms(): Array[Byte] = {
    val kms = KmsClient.create()
    val createKeyRequest = CreateKeyRequest.builder()
      .keySpec(KeySpec.ECC_NIST_EDWARDS25519)
      .keyUsage(KeyUsageType.SIGN_VERIFY)
      .build()
    val keyId = kms.createKey(createKeyRequest).keyMetadata().keyId()
    val signRequest = SignRequest.builder()
      .keyId(keyId)
      .message(SdkBytes.fromByteArray(message))
      .messageType(MessageType.RAW)
      .signingAlgorithm(SigningAlgorithmSpec.ED25519_SHA_512)
      .build()
    kms.sign(signRequest).signature().asByteArray()
  }

  def eddsaWithGcpKms(): Array[Byte] = {
    val client = KeyManagementServiceClient.create()
    try {
      val versionTemplate = CryptoKeyVersionTemplate.newBuilder()
        .setAlgorithm(CryptoKeyVersion.CryptoKeyVersionAlgorithm.EC_SIGN_ED25519)
        .build()
      val cryptoKey = CryptoKey.newBuilder()
        .setPurpose(CryptoKey.CryptoKeyPurpose.ASYMMETRIC_SIGN)
        .setVersionTemplate(versionTemplate)
        .build()
      client.createCryptoKey(KeyRingName.of("sample-project", "global", "sample-ring"), "sample-ed25519-key", cryptoKey)
      val signRequest = AsymmetricSignRequest.newBuilder()
        .setName(CryptoKeyVersionName.of("sample-project", "global", "sample-ring", "sample-ed25519-key", "1").toString)
        .setData(ByteString.copyFrom(message))
        .build()
      client.asymmetricSign(signRequest).getSignature.toByteArray
    } finally {
      client.close()
    }
  }
}
