package crypto.ecdsa

import cats.effect.IO
import cats.effect.unsafe.implicits.global
import com.amazonaws.services.kms.AWSKMSClientBuilder
import com.amazonaws.services.kms.model.{SignRequest => SignRequestV1}
import com.auth0.jwt.JWT
import com.auth0.jwt.algorithms.Algorithm
import com.azure.identity.DefaultAzureCredentialBuilder
import com.azure.security.keyvault.keys.KeyClientBuilder
import com.azure.security.keyvault.keys.cryptography.CryptographyClientBuilder
import com.azure.security.keyvault.keys.cryptography.models.SignatureAlgorithm
import com.azure.security.keyvault.keys.models.CreateEcKeyOptions
import com.azure.security.keyvault.keys.models.KeyCurveName
import com.google.cloud.kms.v1.CryptoKey
import com.google.cloud.kms.v1.CryptoKey.CryptoKeyPurpose
import com.google.cloud.kms.v1.CryptoKeyVersion.CryptoKeyVersionAlgorithm
import com.google.cloud.kms.v1.CryptoKeyVersionName
import com.google.cloud.kms.v1.CryptoKeyVersionTemplate
import com.google.cloud.kms.v1.Digest
import com.google.cloud.kms.v1.KeyManagementServiceClient
import com.google.cloud.kms.v1.KeyRingName
import com.google.crypto.tink.KeyTemplates
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.PublicKeySign
import com.google.crypto.tink.PublicKeyVerify
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.signature.EcdsaParameters
import com.google.crypto.tink.signature.PredefinedSignatureParameters
import com.google.crypto.tink.signature.SignatureConfig
import com.google.crypto.tink.subtle.EcdsaSignJce
import com.google.crypto.tink.subtle.EcdsaVerifyJce
import com.google.crypto.tink.subtle.EllipticCurves
import com.google.crypto.tink.subtle.Enums
import com.google.protobuf.ByteString
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.JWSObject
import com.nimbusds.jose.Payload
import com.nimbusds.jose.crypto.ECDSAVerifier
import com.nimbusds.jose.crypto.{ECDSASigner => NimbusEcdsaSigner}
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import fr.acinq.bitcoin.ByteVector32
import fr.acinq.bitcoin.Crypto
import fr.acinq.bitcoin.Crypto.PrivateKey
import io.jsonwebtoken.Jwts
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Security
import java.security.Signature
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.Date
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x9.ECNamedCurveTable
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.ec.CustomNamedCurves
import org.bouncycastle.crypto.generators.ECKeyPairGenerator
import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.crypto.params.ECKeyGenerationParameters
import org.bouncycastle.crypto.params.ParametersWithRandom
import org.bouncycastle.crypto.signers.DSADigestSigner
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.signers.HMacDSAKCalculator
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.jose4j.jwk.EcJwkGenerator
import org.jose4j.jws.AlgorithmIdentifiers
import org.jose4j.jws.JsonWebSignature
import org.jose4j.keys.{EllipticCurves => Jose4jEllipticCurves}
import org.web3j.crypto.Keys
import org.web3j.crypto.Sign
import pdi.jwt.Jwt
import pdi.jwt.JwtAlgorithm
import pdi.jwt.JwtClaim
import scodec.bits.ByteVector
import software.amazon.awssdk.core.SdkBytes
import software.amazon.awssdk.services.kms.KmsClient
import software.amazon.awssdk.services.kms.model.MessageType
import software.amazon.awssdk.services.kms.model.SignRequest
import software.amazon.awssdk.services.kms.model.SigningAlgorithmSpec
import tsec.signature.jca.SHA256withECDSA

object EcdsaSamples {
  private val sampleMessage: Array[Byte] = "sample message".getBytes(StandardCharsets.UTF_8)

  private def sha256(data: Array[Byte]): Array[Byte] = {
    MessageDigest.getInstance("SHA-256").digest(data)
  }

  def ecdsaWithJca(): Boolean = {
    val keyPairGenerator = KeyPairGenerator.getInstance("EC")
    keyPairGenerator.initialize(new ECGenParameterSpec("secp256r1"))
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("SHA256withECDSA")
    signer.initSign(keyPair.getPrivate)
    signer.update(sampleMessage)
    val signature = signer.sign()
    val verifier = Signature.getInstance("SHA256withECDSA")
    verifier.initVerify(keyPair.getPublic)
    verifier.update(sampleMessage)
    verifier.verify(signature)
  }

  def ecdsaWithJcaP1363Format(): Array[Byte] = {
    val keyPairGenerator = KeyPairGenerator.getInstance("EC")
    keyPairGenerator.initialize(new ECGenParameterSpec("secp384r1"))
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("SHA384withECDSAinP1363Format")
    signer.initSign(keyPair.getPrivate)
    signer.update(sampleMessage)
    signer.sign()
  }

  def ecdsaWithBouncyCastleProvider(): Array[Byte] = {
    Security.addProvider(new BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("ECDSA", "BC")
    keyPairGenerator.initialize(new ECGenParameterSpec("secp256k1"))
    val keyPair = keyPairGenerator.generateKeyPair()
    val publicKey = KeyFactory.getInstance("ECDSA", "BC").generatePublic(new X509EncodedKeySpec(keyPair.getPublic.getEncoded))
    val signer = Signature.getInstance("SHA256withPLAIN-ECDSA", "BC")
    signer.initSign(keyPair.getPrivate)
    signer.update(sampleMessage)
    val signature = signer.sign()
    val verifier = Signature.getInstance("SHA256withPLAIN-ECDSA", "BC")
    verifier.initVerify(publicKey)
    verifier.update(sampleMessage)
    require(verifier.verify(signature))
    signature
  }

  def ecdsaDeterministicWithBouncyCastleProvider(): Array[Byte] = {
    Security.addProvider(new BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("EC", "BC")
    keyPairGenerator.initialize(new ECGenParameterSpec("P-256"))
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("SHA256withECDDSA", "BC")
    signer.initSign(keyPair.getPrivate)
    signer.update(sampleMessage)
    signer.sign()
  }

  def ecdsaWithBouncyCastleLightweight(): Boolean = {
    val domain = new ECDomainParameters(ECNamedCurveTable.getByName("secp256r1"))
    val keyPairGenerator = new ECKeyPairGenerator()
    keyPairGenerator.init(new ECKeyGenerationParameters(domain, new SecureRandom()))
    val keyPair = keyPairGenerator.generateKeyPair()
    val messageHash = sha256(sampleMessage)
    val signer = new ECDSASigner(new HMacDSAKCalculator(new SHA256Digest()))
    signer.init(true, keyPair.getPrivate)
    val Array(r, s) = signer.generateSignature(messageHash)
    val verifier = new ECDSASigner()
    verifier.init(false, keyPair.getPublic)
    verifier.verifySignature(messageHash, r, s)
  }

  def ecdsaWithBouncyCastleDsaDigestSigner(): Array[Byte] = {
    val domain = new ECDomainParameters(CustomNamedCurves.getByName("secp256k1"))
    val keyPairGenerator = new ECKeyPairGenerator()
    keyPairGenerator.init(new ECKeyGenerationParameters(domain, new SecureRandom()))
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = new DSADigestSigner(new ECDSASigner(), new SHA256Digest())
    signer.init(true, new ParametersWithRandom(keyPair.getPrivate, new SecureRandom()))
    signer.update(sampleMessage, 0, sampleMessage.length)
    signer.generateSignature()
  }

  def ecdsaWithBouncyCastleCertificateSigner(): Array[Byte] = {
    Security.addProvider(new BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("EC", "BC")
    keyPairGenerator.initialize(new ECGenParameterSpec("secp384r1"))
    val keyPair = keyPairGenerator.generateKeyPair()
    val subject = new X500Name("CN=sample")
    val notBefore = new Date()
    val notAfter = new Date(notBefore.getTime + 86400000L)
    val certificateBuilder = new JcaX509v3CertificateBuilder(subject, BigInteger.ONE, notBefore, notAfter, subject, keyPair.getPublic)
    val contentSigner = new JcaContentSignerBuilder("SHA384withECDSA").setProvider("BC").build(keyPair.getPrivate)
    certificateBuilder.build(contentSigner).getEncoded
  }

  def ecdsaWithTinkKeyTemplate(): Array[Byte] = {
    SignatureConfig.register()
    val privateHandle = KeysetHandle.generateNew(KeyTemplates.get("ECDSA_P256"))
    val signer = privateHandle.getPrimitive(RegistryConfiguration.get(), classOf[PublicKeySign])
    val signature = signer.sign(sampleMessage)
    val verifier = privateHandle.getPublicKeysetHandle.getPrimitive(RegistryConfiguration.get(), classOf[PublicKeyVerify])
    verifier.verify(signature, sampleMessage)
    signature
  }

  def ecdsaWithTinkPredefinedParameters(): Array[Byte] = {
    SignatureConfig.register()
    val privateHandle = KeysetHandle.generateNew(PredefinedSignatureParameters.ECDSA_P384)
    val signer = privateHandle.getPrimitive(RegistryConfiguration.get(), classOf[PublicKeySign])
    signer.sign(sampleMessage)
  }

  def ecdsaWithTinkParameters(): Array[Byte] = {
    SignatureConfig.register()
    val parameters = EcdsaParameters.builder()
      .setCurveType(EcdsaParameters.CurveType.NIST_P256)
      .setHashType(EcdsaParameters.HashType.SHA256)
      .setSignatureEncoding(EcdsaParameters.SignatureEncoding.IEEE_P1363)
      .setVariant(EcdsaParameters.Variant.NO_PREFIX)
      .build()
    val privateHandle = KeysetHandle.generateNew(parameters)
    val signer = privateHandle.getPrimitive(RegistryConfiguration.get(), classOf[PublicKeySign])
    signer.sign(sampleMessage)
  }

  def ecdsaWithTinkSubtle(): Array[Byte] = {
    val keyPair = EllipticCurves.generateKeyPair(EllipticCurves.CurveType.NIST_P256)
    val signer = new EcdsaSignJce(keyPair.getPrivate.asInstanceOf[ECPrivateKey], Enums.HashType.SHA256, EllipticCurves.EcdsaEncoding.DER)
    val signature = signer.sign(sampleMessage)
    val verifier = new EcdsaVerifyJce(keyPair.getPublic.asInstanceOf[ECPublicKey], Enums.HashType.SHA256, EllipticCurves.EcdsaEncoding.DER)
    verifier.verify(signature, sampleMessage)
    signature
  }

  def ecdsaWithNimbusJoseJwt(): String = {
    val jwk = new ECKeyGenerator(Curve.P_256).keyID("ecdsa-key").generate()
    val header = new JWSHeader.Builder(JWSAlgorithm.ES256).keyID(jwk.getKeyID).build()
    val jwsObject = new JWSObject(header, new Payload("sample message"))
    jwsObject.sign(new NimbusEcdsaSigner(jwk))
    require(jwsObject.verify(new ECDSAVerifier(jwk.toPublicJWK)))
    jwsObject.serialize()
  }

  def ecdsaWithJjwt(): String = {
    val keyPair = Jwts.SIG.ES256.keyPair().build()
    val token = Jwts.builder()
      .subject("sample-subject")
      .signWith(keyPair.getPrivate, Jwts.SIG.ES256)
      .compact()
    Jwts.parser().verifyWith(keyPair.getPublic).build().parseSignedClaims(token)
    token
  }

  def ecdsaWithAuth0JavaJwt(): String = {
    val keyPairGenerator = KeyPairGenerator.getInstance("EC")
    keyPairGenerator.initialize(new ECGenParameterSpec("secp256r1"))
    val keyPair = keyPairGenerator.generateKeyPair()
    val algorithm = Algorithm.ECDSA256(keyPair.getPublic.asInstanceOf[ECPublicKey], keyPair.getPrivate.asInstanceOf[ECPrivateKey])
    val token = JWT.create().withIssuer("sample-issuer").sign(algorithm)
    JWT.require(algorithm).build().verify(token)
    token
  }

  def ecdsaWithJose4j(): String = {
    val jwk = EcJwkGenerator.generateJwk(Jose4jEllipticCurves.P256)
    val jws = new JsonWebSignature()
    jws.setPayload("sample message")
    jws.setKey(jwk.getPrivateKey)
    jws.setAlgorithmHeaderValue(AlgorithmIdentifiers.ECDSA_USING_P256_CURVE_AND_SHA256)
    jws.getCompactSerialization
  }

  def ecdsaWithJwtScala(): String = {
    val keyPairGenerator = KeyPairGenerator.getInstance("EC")
    keyPairGenerator.initialize(new ECGenParameterSpec("secp384r1"))
    val keyPair = keyPairGenerator.generateKeyPair()
    val token = Jwt.encode(JwtClaim(subject = Some("sample-subject")), keyPair.getPrivate, JwtAlgorithm.ES384)
    Jwt.decode(token, keyPair.getPublic, Seq(JwtAlgorithm.ES384)).get
    token
  }

  def ecdsaWithTsec(): Boolean = {
    val program: IO[Boolean] = for {
      keyPair <- SHA256withECDSA.generateKeyPair[IO]
      signature <- SHA256withECDSA.sign[IO](sampleMessage, keyPair.privateKey)
      verified <- SHA256withECDSA.verifyBool[IO](sampleMessage, signature, keyPair.publicKey)
    } yield verified
    program.unsafeRunSync()
  }

  def ecdsaWithBitcoinLib(): Boolean = {
    val privateKey = PrivateKey(ByteVector32(ByteVector(sha256("sample seed".getBytes(StandardCharsets.UTF_8)))))
    val messageHash = ByteVector32(ByteVector(sha256(sampleMessage)))
    val signature = Crypto.sign(messageHash, privateKey)
    Crypto.verifySignature(messageHash, signature, privateKey.publicKey)
  }

  def ecdsaWithWeb3j(): BigInteger = {
    val keyPair = Keys.createEcKeyPair()
    val signatureData = Sign.signMessage(sampleMessage, keyPair)
    Sign.signedMessageToKey(sampleMessage, signatureData)
  }

  def ecdsaWithAwsKms(keyId: String): Array[Byte] = {
    val kmsClient = KmsClient.create()
    val signRequest = SignRequest.builder()
      .keyId(keyId)
      .message(SdkBytes.fromByteArray(sha256(sampleMessage)))
      .messageType(MessageType.DIGEST)
      .signingAlgorithm(SigningAlgorithmSpec.ECDSA_SHA_256)
      .build()
    kmsClient.sign(signRequest).signature().asByteArray()
  }

  def ecdsaWithAwsKmsSdkV1(keyId: String): ByteBuffer = {
    val kmsClient = AWSKMSClientBuilder.defaultClient()
    val signRequest = new SignRequestV1()
      .withKeyId(keyId)
      .withMessage(ByteBuffer.wrap(sha256(sampleMessage)))
      .withMessageType("DIGEST")
      .withSigningAlgorithm("ECDSA_SHA_384")
    kmsClient.sign(signRequest).getSignature
  }

  def ecdsaWithGcpKms(): ByteString = {
    val kmsClient = KeyManagementServiceClient.create()
    val cryptoKey = CryptoKey.newBuilder()
      .setPurpose(CryptoKeyPurpose.ASYMMETRIC_SIGN)
      .setVersionTemplate(CryptoKeyVersionTemplate.newBuilder().setAlgorithm(CryptoKeyVersionAlgorithm.EC_SIGN_P256_SHA256))
      .build()
    kmsClient.createCryptoKey(KeyRingName.of("sample-project", "global", "sample-ring"), "sample-ecdsa-key", cryptoKey)
    val versionName = CryptoKeyVersionName.of("sample-project", "global", "sample-ring", "sample-ecdsa-key", "1")
    val digest = Digest.newBuilder().setSha256(ByteString.copyFrom(sha256(sampleMessage))).build()
    kmsClient.asymmetricSign(versionName, digest).getSignature
  }

  def ecdsaWithAzureKeyVault(): Array[Byte] = {
    val credential = new DefaultAzureCredentialBuilder().build()
    val keyClient = new KeyClientBuilder().vaultUrl("https://sample.vault.azure.net").credential(credential).buildClient()
    val ecKey = keyClient.createEcKey(new CreateEcKeyOptions("sample-ec-key").setCurveName(KeyCurveName.P_256))
    val cryptographyClient = new CryptographyClientBuilder().keyIdentifier(ecKey.getId).credential(credential).buildClient()
    cryptographyClient.signData(SignatureAlgorithm.ES256, sampleMessage).getSignature
  }
}
